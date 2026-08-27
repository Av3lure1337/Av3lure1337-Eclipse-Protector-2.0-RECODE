$ErrorActionPreference = 'Stop'
$enc = New-Object System.Text.UTF8Encoding($true)

$root = 'C:\Users\av3lure1337\Desktop\coding\My Protection\Eclipse 2.0 Recode\Eclipse 2.0 Recode'

function Write-Cs($path, $b64) {
    $bytes = [System.Convert]::FromBase64String($b64)
    $text = [System.Text.Encoding]::UTF8.GetString($bytes)
    $text = $text -replace "`r`n", "`n"
    $text = $text -replace "`n", "`r`n"
    [System.IO.File]::WriteAllText($path, $text, $enc)
    Write-Host "Wrote: $path"
}
