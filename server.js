const express = require('express');
const path = require('path');
const { exec, spawn } = require('child_process');
const { createHash, timingSafeEqual } = require('crypto');

const AUTHORIZATION_ENV = 'AD_API_AUTHZ';
const DEFAULT_USERS_OU = 'CN=Users,DC=domain,DC=local';
const DOMAIN_SEARCH_BASE = 'DC=domain,DC=local';
const DOMAIN_DIRECTORY = 'domain';

// Every AD operation names the resources a principal must be allowed to use.
// Permissions are exact-match and default-deny; "*" must be granted explicitly.
const OPERATION_RESOURCE_TYPES = Object.freeze({
  'create-user': ['user', 'ou'],
  'set-photo': ['user'],
  'update-user': ['user'],
  'reset-password': ['user'],
  'enable-user': ['user'],
  'disable-user': ['user'],
  'delete-user': ['user'],
  'add-to-group': ['user', 'group'],
  'remove-from-group': ['user', 'group'],
  'get-user': ['user'],
  'list-users': ['ou'],
  'search-users': ['directory'],
  'get-groups': ['user'],
  'get-group-members': ['group'],
  'check-user': ['user']
});

function authorizationConfigError(message) {
  throw new Error(`${AUTHORIZATION_ENV}: ${message}`);
}

function normalizeResource(value) {
  return value.toLowerCase();
}

function loadAuthorizationConfig(serialized) {
  if (!serialized) return [];

  let config;
  try {
    config = JSON.parse(serialized);
  } catch {
    return authorizationConfigError('must contain valid JSON');
  }

  if (!config || !Array.isArray(config.principals)) {
    return authorizationConfigError('must define a principals array');
  }

  const principalIds = new Set();
  const tokenDigests = new Set();

  return config.principals.map((principal, principalIndex) => {
    const prefix = `principals[${principalIndex}]`;
    if (!principal || typeof principal.id !== 'string' || !principal.id.trim()) {
      return authorizationConfigError(`${prefix}.id must be a non-empty string`);
    }
    if (principalIds.has(principal.id)) {
      return authorizationConfigError(`${prefix}.id must be unique`);
    }
    principalIds.add(principal.id);

    if (typeof principal.tokenSha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(principal.tokenSha256)) {
      return authorizationConfigError(`${prefix}.tokenSha256 must be a SHA-256 hex digest`);
    }
    const digestHex = principal.tokenSha256.toLowerCase();
    if (tokenDigests.has(digestHex)) {
      return authorizationConfigError(`${prefix}.tokenSha256 must be unique`);
    }
    tokenDigests.add(digestHex);

    if (!Array.isArray(principal.permissions)) {
      return authorizationConfigError(`${prefix}.permissions must be an array`);
    }

    const permissions = new Map();
    principal.permissions.forEach((permission, permissionIndex) => {
      const permissionPrefix = `${prefix}.permissions[${permissionIndex}]`;
      if (!permission || !Object.hasOwn(OPERATION_RESOURCE_TYPES, permission.operation)) {
        return authorizationConfigError(`${permissionPrefix}.operation is not supported`);
      }
      if (permissions.has(permission.operation)) {
        return authorizationConfigError(`${permissionPrefix}.operation must be unique for the principal`);
      }
      if (!permission.resources || typeof permission.resources !== 'object' || Array.isArray(permission.resources)) {
        return authorizationConfigError(`${permissionPrefix}.resources must be an object`);
      }

      const expectedTypes = OPERATION_RESOURCE_TYPES[permission.operation];
      const suppliedTypes = Object.keys(permission.resources);
      if (suppliedTypes.some(type => !expectedTypes.includes(type))) {
        return authorizationConfigError(`${permissionPrefix}.resources contains an unsupported resource type`);
      }

      const resources = new Map();
      expectedTypes.forEach(type => {
        const values = permission.resources[type];
        if (!Array.isArray(values) || values.length === 0) {
          return authorizationConfigError(`${permissionPrefix}.resources.${type} must be a non-empty array`);
        }
        const normalizedValues = values.map((value, valueIndex) => {
          if (typeof value !== 'string' || value.length === 0) {
            return authorizationConfigError(
              `${permissionPrefix}.resources.${type}[${valueIndex}] must be a non-empty string`
            );
          }
          return normalizeResource(value);
        });
        resources.set(type, new Set(normalizedValues));
      });

      permissions.set(permission.operation, resources);
    });

    return {
      id: principal.id,
      tokenDigest: Buffer.from(digestHex, 'hex'),
      permissions
    };
  });
}

const authorizedPrincipals = loadAuthorizationConfig(process.env[AUTHORIZATION_ENV]);

const app = express();

function rejectAuthentication(res) {
  res.set('WWW-Authenticate', 'Bearer realm="ad-api"');
  return res.status(401).json({ error: 'Authentication required' });
}

function authenticate(req, res, next) {
  const header = req.get('authorization') || '';
  const match = /^Bearer ([^\s,]+)$/i.exec(header);
  if (!match || Buffer.byteLength(match[1], 'utf8') < 32 || match[1].length > 4096) {
    return rejectAuthentication(res);
  }

  const requestDigest = createHash('sha256').update(match[1], 'utf8').digest();
  let matchedPrincipal = null;
  authorizedPrincipals.forEach(principal => {
    if (timingSafeEqual(requestDigest, principal.tokenDigest)) matchedPrincipal = principal;
  });

  if (!matchedPrincipal) return rejectAuthentication(res);
  req.authPrincipal = matchedPrincipal;
  return next();
}

function requestedResource(type, value) {
  const sanitized = sanitize(value);
  return sanitized ? { type, value: sanitized } : null;
}

function authorize(operation, getResources) {
  return (req, res, next) => {
    const permission = req.authPrincipal.permissions.get(operation);
    if (!permission) return res.status(403).json({ error: 'Forbidden' });

    const resources = getResources(req);
    const expectedTypes = OPERATION_RESOURCE_TYPES[operation];
    const hasEveryTarget = resources.length === expectedTypes.length && expectedTypes.every(
      (type, index) => resources[index] && resources[index].type === type
    );
    if (!hasEveryTarget) return res.status(403).json({ error: 'Forbidden' });

    const permitted = resources.every(resource => {
      const allowedValues = permission.get(resource.type);
      return allowedValues && (
        allowedValues.has('*') || allowedValues.has(normalizeResource(resource.value))
      );
    });

    if (!permitted) return res.status(403).json({ error: 'Forbidden' });
    return next();
  };
}

function securedRoute(method, path, operation, getResources, handler) {
  app[method](path, authorize(operation, getResources), handler);
}

app.use(authenticate);
app.use(express.json());

const MAX_PHOTO_BYTES = 100 * 1024;
const MAX_PHOTO_BASE64_LENGTH = Math.ceil(MAX_PHOTO_BYTES / 3) * 4;
const SET_PHOTO_SCRIPT = path.join(__dirname, 'scripts', 'set-photo.ps1');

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

function decodePhotoBase64(photoBase64) {
  if (typeof photoBase64 !== 'string') {
    throw new Error('photoBase64 must be a Base64 string');
  }

  const dataUriPrefix = photoBase64.match(/^data:image\/[a-z0-9!#$&^_.+-]+;base64,/i);
  const encoded = dataUriPrefix
    ? photoBase64.slice(dataUriPrefix[0].length)
    : photoBase64;

  const canonicalBase64 =
    /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
  if (!encoded || encoded.length > MAX_PHOTO_BASE64_LENGTH || !canonicalBase64.test(encoded)) {
    throw new Error('photoBase64 must be canonical Base64 for an image up to 100 KiB');
  }

  const photoBytes = Buffer.from(encoded, 'base64');
  if (photoBytes.length > MAX_PHOTO_BYTES || photoBytes.toString('base64') !== encoded) {
    throw new Error('photoBase64 must be canonical Base64 for an image up to 100 KiB');
  }

  return photoBytes;
}

function setPhoto(username, photoBytes) {
  return new Promise((resolve, reject) => {
    const child = spawn(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-File', SET_PHOTO_SCRIPT],
      {
        env: { ...process.env, AD_PROXY_PHOTO_USERNAME: username },
        shell: false,
        stdio: ['pipe', 'ignore', 'pipe'],
        timeout: 15000,
        windowsHide: true
      }
    );

    let settled = false;
    let stderr = '';
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', chunk => {
      stderr += chunk;
    });

    const rejectOnce = error => {
      if (settled) return;
      settled = true;
      reject(error);
    };

    child.on('error', error => rejectOnce(error.message));
    child.stdin.on('error', error => {
      if (!child.killed) child.kill();
      rejectOnce(error.message);
    });
    child.on('close', (code, signal) => {
      if (settled) return;
      settled = true;
      if (code !== 0) {
        return reject(
          stderr.trim() ||
          (signal ? `PowerShell terminated by ${signal}` : `PowerShell exited with code ${code}`)
        );
      }
      resolve();
    });

    child.stdin.end(photoBytes);
  });
}

// ════════════════════════════════════════════════════════
//  WRITE ENDPOINTS
// ════════════════════════════════════════════════════════

// POST /create-user
securedRoute('post', '/create-user', 'create-user', req => [
  requestedResource('user', req.body?.username),
  requestedResource('ou', req.body?.ou || DEFAULT_USERS_OU)
], async (req, res) => {
  const { username, firstname, lastname, password, ou } = req.body;
  if (!username || !firstname || !lastname || !password)
    return res.status(400).json({ error: 'username, firstname, lastname, password are required' });

  const u  = sanitize(username);
  const fn = sanitize(firstname);
  const ln = sanitize(lastname);
  const pw = sanitize(password);
  const path = ou ? sanitize(ou) : DEFAULT_USERS_OU;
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
securedRoute('post', '/set-photo', 'set-photo', req => [
  requestedResource('user', req.body?.username)
], async (req, res) => {
  const { username, photoBase64 } = req.body;
  if (!username || !photoBase64)
    return res.status(400).json({ error: 'username and photoBase64 are required' });

  const u = sanitize(username);
  let photoBytes;
  try {
    photoBytes = decodePhotoBase64(photoBase64);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  try {
    await setPhoto(u, photoBytes);
    res.json({ message: `Photo set for user ${u}.` });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// PUT /update-user/:username
securedRoute('put', '/update-user/:username', 'update-user', req => [
  requestedResource('user', req.params.username)
], async (req, res) => {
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
securedRoute('post', '/reset-password', 'reset-password', req => [
  requestedResource('user', req.body?.username)
], async (req, res) => {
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
securedRoute('post', '/enable-user', 'enable-user', req => [
  requestedResource('user', req.body?.username)
], async (req, res) => {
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
securedRoute('post', '/disable-user', 'disable-user', req => [
  requestedResource('user', req.body?.username)
], async (req, res) => {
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
securedRoute('delete', '/delete-user/:username', 'delete-user', req => [
  requestedResource('user', req.params.username)
], async (req, res) => {
  const u = sanitize(req.params.username);
  try {
    await runPS(`Remove-ADUser -Identity '${u}' -Confirm:$false`);
    res.json({ message: `User ${u} deleted.` });
  } catch (err) {
    res.status(500).json({ error: err });
  }
});

// POST /add-to-group
securedRoute('post', '/add-to-group', 'add-to-group', req => [
  requestedResource('user', req.body?.username),
  requestedResource('group', req.body?.group)
], async (req, res) => {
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
securedRoute('post', '/remove-from-group', 'remove-from-group', req => [
  requestedResource('user', req.body?.username),
  requestedResource('group', req.body?.group)
], async (req, res) => {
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
securedRoute('get', '/get-user/:username', 'get-user', req => [
  requestedResource('user', req.params.username)
], async (req, res) => {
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
securedRoute('get', '/list-users', 'list-users', req => [
  requestedResource('ou', req.query.ou || DOMAIN_SEARCH_BASE)
], async (req, res) => {
  const ou     = req.query.ou     ? sanitize(req.query.ou)     : DOMAIN_SEARCH_BASE;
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
securedRoute('get', '/search-users', 'search-users', () => [
  requestedResource('directory', DOMAIN_DIRECTORY)
], async (req, res) => {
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
securedRoute('get', '/get-groups/:username', 'get-groups', req => [
  requestedResource('user', req.params.username)
], async (req, res) => {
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
securedRoute('get', '/get-group-members/:group', 'get-group-members', req => [
  requestedResource('group', req.params.group)
], async (req, res) => {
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
securedRoute('get', '/check-user/:username', 'check-user', req => [
  requestedResource('user', req.params.username)
], async (req, res) => {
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
