Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$maxPhotoBytes = 100 * 1024
$username = [Environment]::GetEnvironmentVariable('AD_PROXY_PHOTO_USERNAME', 'Process')
if ([String]::IsNullOrWhiteSpace($username)) {
  throw 'AD_PROXY_PHOTO_USERNAME is required.'
}

$standardInput = [Console]::OpenStandardInput()
$photoStream = New-Object System.IO.MemoryStream
try {
  $standardInput.CopyTo($photoStream)
  $photoBytes = $photoStream.ToArray()
} finally {
  $photoStream.Dispose()
}

if ($photoBytes.Length -eq 0 -or $photoBytes.Length -gt $maxPhotoBytes) {
  throw 'Photo input must contain between 1 byte and 100 KiB.'
}

$user = Get-ADUser -Identity $username -Properties thumbnailPhoto
if ($user.thumbnailPhoto) {
  Set-ADUser -Identity $username -Replace @{thumbnailPhoto=$photoBytes}
} else {
  Set-ADUser -Identity $username -Add @{thumbnailPhoto=$photoBytes}
}
