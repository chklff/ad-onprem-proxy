const express = require('express');
const { exec } = require('child_process');

const app = express();
app.use(express.json());

// ─── Sanitize input to prevent PowerShell injection ───────────────────────────
function sanitize(input) {
  if (typeof input !== 'string') return '';
  return input.replace(/[`'"\$\|;&<>{}()\[\]]/g, '');
}

function runPS(psCommand) {
  return new Promise((resolve, reject) => {
    console.log(`[PS] Executing: ${psCommand}`);
    exec(`powershell.exe -NoProfile -NonInteractive -Command "${psCommand}"`,
      { timeout: 15000 },
      (error, stdout, stderr) => {
        if (error) {
          console.error(`[PS Error] ${stderr}`);
          return reject(stderr || error.message);
        }
        resolve(stdout.trim());
      }
    );
  });
}

// ════════════════════════════════════════════════════════
//  WRITE ENDPOINTS
// ════════════════════════════════════════════════════════

// POST /create-user
app.post('/create-user', async (req, res) => {
  const { username, firstname, lastname, password, ou } = req.body;
  if (!username || !firstname || !lastname || !password)
    return res.status(400).json({ error: 'username, firstname, lastname, password are required' });

  const u  = sanitize(username);
  const fn = sanitize(firstname);
  const ln = sanitize(lastname);
  const pw = sanitize(password);
  const path = ou ? sanitize(ou) : 'CN=Users,DC=domain,DC=local';
  const dn = `${fn} ${ln}`;

  try {
    await runPS(
      `New-ADUser -Name '${dn}' -SamAccountName '${u}' -GivenName '${fn}' -Surname '${ln}' ` +
      `-AccountPassword (ConvertTo-SecureString '${pw}' -AsPlainText -Force) ` +
      `-Enabled $true -Path '${path}'`
    );
    res.json({ message: `User ${u} created successfully.` });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// POST /set-photo
// Body: { "username": "jsmith", "photoBase64": "<base64 string from Workday>" }
app.post('/set-photo', async (req, res) => {
  const { username, photoBase64 } = req.body;
  if (!username || !photoBase64)
    return res.status(400).json({ error: 'username and photoBase64 are required' });

  const u = sanitize(username);

  // Strip data URI prefix if present e.g. "data:image/jpeg;base64,..."
  const cleanBase64 = photoBase64.replace(/^data:image\/\w+;base64,/, '');

  const psCommand =
    `$bytes = [Convert]::FromBase64String('${cleanBase64}'); ` +
    `$u = Get-ADUser -Identity '${u}' -Properties thumbnailPhoto; ` +
    `if ($u.thumbnailPhoto) { Set-ADUser -Identity '${u}' -Replace @{thumbnailPhoto=$bytes} } ` +
    `else { Set-ADUser -Identity '${u}' -Add @{thumbnailPhoto=$bytes} }`;

  try {
    await runPS(psCommand);
    res.json({ message: `Photo set for user ${u}.` });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// PUT /update-user/:username
app.put('/update-user/:username', async (req, res) => {
  const u = sanitize(req.params.username);
  const { title, department, email, phone } = req.body;

  const parts = [];
  if (title)      parts.push(`-Title '${sanitize(title)}'`);
  if (department) parts.push(`-Department '${sanitize(department)}'`);
  if (email)      parts.push(`-EmailAddress '${sanitize(email)}'`);
  if (phone)      parts.push(`-OfficePhone '${sanitize(phone)}'`);

  if (!parts.length) return res.status(400).json({ error: 'No fields to update.' });

  try {
    await runPS(`Set-ADUser -Identity '${u}' ${parts.join(' ')}`);
    res.json({ message: `User ${u} updated.` });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// POST /reset-password
app.post('/reset-password', async (req, res) => {
  const { username, newPassword } = req.body;
  if (!username || !newPassword)
    return res.status(400).json({ error: 'username and newPassword are required' });

  const u  = sanitize(username);
  const pw = sanitize(newPassword);

  try {
    await runPS(
      `Set-ADAccountPassword -Identity '${u}' ` +
      `-NewPassword (ConvertTo-SecureString '${pw}' -AsPlainText -Force) -Reset`
    );
    res.json({ message: `Password for ${u} reset successfully.` });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// POST /enable-user
app.post('/enable-user', async (req, res) => {
  const u = sanitize(req.body.username);
  if (!u) return res.status(400).json({ error: 'username is required' });
  try {
    await runPS(`Enable-ADAccount -Identity '${u}'`);
    res.json({ message: `User ${u} enabled.` });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// POST /disable-user
app.post('/disable-user', async (req, res) => {
  const u = sanitize(req.body.username);
  if (!u) return res.status(400).json({ error: 'username is required' });
  try {
    await runPS(`Disable-ADAccount -Identity '${u}'`);
    res.json({ message: `User ${u} disabled.` });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// DELETE /delete-user/:username
app.delete('/delete-user/:username', async (req, res) => {
  const u = sanitize(req.params.username);
  try {
    await runPS(`Remove-ADUser -Identity '${u}' -Confirm:$false`);
    res.json({ message: `User ${u} deleted.` });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// POST /add-to-group
app.post('/add-to-group', async (req, res) => {
  const { username, group } = req.body;
  if (!username || !group) return res.status(400).json({ error: 'username and group are required' });
  const u = sanitize(username);
  const g = sanitize(group);
  try {
    await runPS(`Add-ADGroupMember -Identity '${g}' -Members '${u}'`);
    res.json({ message: `User ${u} added to group ${g}.` });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// POST /remove-from-group
app.post('/remove-from-group', async (req, res) => {
  const { username, group } = req.body;
  if (!username || !group) return res.status(400).json({ error: 'username and group are required' });
  const u = sanitize(username);
  const g = sanitize(group);
  try {
    await runPS(`Remove-ADGroupMember -Identity '${g}' -Members '${u}' -Confirm:$false`);
    res.json({ message: `User ${u} removed from group ${g}.` });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// ════════════════════════════════════════════════════════
//  READ ENDPOINTS
// ════════════════════════════════════════════════════════

// GET /get-user/:username
app.get('/get-user/:username', async (req, res) => {
  const u = sanitize(req.params.username);
  try {
    const out = await runPS(
      `Get-ADUser -Identity '${u}' -Properties DisplayName,EmailAddress,Title,Department,Enabled,DistinguishedName | ConvertTo-Json`
    );
    res.json(JSON.parse(out));
  } catch (err) {
    res.status(404).json({ error: err });
  }
});

// GET /list-users?ou=OU=Sales,DC=domain,DC=local&filter=*
app.get('/list-users', async (req, res) => {
  const ou     = req.query.ou     ? sanitize(req.query.ou)     : 'DC=domain,DC=local';
  const filter = req.query.filter ? sanitize(req.query.filter) : '*';
  try {
    const out = await runPS(
      `Get-ADUser -Filter "${filter}" -SearchBase '${ou}' ` +
      `-Properties DisplayName,EmailAddress,Enabled,Department | ConvertTo-Json`
    );
    // ConvertTo-Json returns object if 1 result, array if many — normalize
    const parsed = JSON.parse(out);
    res.json(Array.isArray(parsed) ? parsed : [parsed]);
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// GET /search-users?query=john
app.get('/search-users', async (req, res) => {
  const q = sanitize(req.query.query || '');
  if (!q) return res.status(400).json({ error: 'query param is required' });
  try {
    const out = await runPS(
      `Get-ADUser -Filter "Name -like '*${q}*'" -Properties DisplayName,EmailAddress,Enabled | ConvertTo-Json`
    );
    const parsed = JSON.parse(out);
    res.json(Array.isArray(parsed) ? parsed : [parsed]);
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// GET /get-groups/:username
app.get('/get-groups/:username', async (req, res) => {
  const u = sanitize(req.params.username);
  try {
    const out = await runPS(
      `Get-ADPrincipalGroupMembership -Identity '${u}' | Select-Object Name,DistinguishedName | ConvertTo-Json`
    );
    const parsed = JSON.parse(out);
    res.json(Array.isArray(parsed) ? parsed : [parsed]);
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// GET /get-group-members/:group
app.get('/get-group-members/:group', async (req, res) => {
  const g = sanitize(req.params.group);
  try {
    const out = await runPS(
      `Get-ADGroupMember -Identity '${g}' | Select-Object Name,SamAccountName,objectClass | ConvertTo-Json`
    );
    const parsed = JSON.parse(out);
    res.json(Array.isArray(parsed) ? parsed : [parsed]);
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// GET /check-user/:username  — returns { exists: true/false }
app.get('/check-user/:username', async (req, res) => {
  const u = sanitize(req.params.username);
  try {
    const out = await runPS(
      `$u = Get-ADUser -Filter "SamAccountName -eq '${u}'"; if ($u) { 'true' } else { 'false' }`
    );
    res.json({ exists: out === 'true' });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// ════════════════════════════════════════════════════════
app.listen(3000, '0.0.0.0', () => {
  console.log('AD API Bridge running on http://localhost:3000');
});
