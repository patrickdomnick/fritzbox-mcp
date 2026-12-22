# Run this yourself in a terminal. It asks for the credentials without showing
# them and saves them in .\secrets, readable only by your Windows account.
# Press Enter to skip a value or keep the one already saved.
$ErrorActionPreference = 'Stop'
$prompts = [ordered]@{
    'fritz_user'     = 'FRITZ!Box user name'
    'fritz_password' = 'FRITZ!Box password'
}

$dir = Join-Path (Split-Path $PSScriptRoot -Parent) 'secrets'
New-Item -ItemType Directory -Force $dir | Out-Null
icacls $dir /inheritance:r /grant:r "$([Security.Principal.WindowsIdentity]::GetCurrent().Name):(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict access to the secrets folder.' }

$tokenPath = Join-Path $dir 'mcp_token'
if (Test-Path $tokenPath) {
    'Kept the existing MCP token.'
} else {
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    [IO.File]::WriteAllText($tokenPath, [BitConverter]::ToString($bytes).Replace('-', '').ToLower())
    'Created a new MCP token.'
}

foreach ($name in $prompts.Keys) {
    $value = [Net.NetworkCredential]::new('', (Read-Host $prompts[$name] -AsSecureString)).Password
    if ($value) {
        [IO.File]::WriteAllText((Join-Path $dir $name), $value)
        "Saved $name."
    } else {
        "Skipped $name."
    }
}
