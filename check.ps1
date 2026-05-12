# check.ps1

# Dot-source the audits file
. ".\audits.ps1"

$Script:AuditResults = New-Object System.Collections.Generic.List[PSCustomObject]

Clear-Host

Write-Host "`n  ╔════════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "  ║             COMPREHENSIVE SYSTEM SECURITY AUDIT                ║" -ForegroundColor Cyan
Write-Host "  ╚════════════════════════════════════════════════════════════════╝`n" -ForegroundColor Cyan

# Discovery and Execution
$AllTests = Get-Command -Name "Audit-*" -CommandType Function
foreach ($Test in $AllTests) {
    Write-Host "  [>] Executing: $($Test.Name -replace 'Audit-', '') ".PadRight(45) -NoNewline -ForegroundColor Gray
    try {
        $res = & $Test.Name
        if ($res) { 
            $Script:AuditResults.Add($res) 
            Write-Host '[ DONE  ]' -ForegroundColor DarkGray
        }
    } catch {
        $errCode = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        Write-Host "[ ERROR ] ($errCode)" -ForegroundColor Red
    }
}

# --- Final Itemization (UTF-8 Box Drawing - Expanded Columns) ---
# Column Widths: Domain(12), Test(45), API(25), Sensitivity(12), Result(8)
Write-Host "`n  ╔══════════════════╦═══════════════════════════════════════════════╦═══════════════════════════╦══════════════╦══════════╗" -ForegroundColor White
Write-Host "  ║ DOMAIN           ║ TEST                                          ║ API / METHOD              ║ SENSITIVITY  ║ RESULT   ║" -ForegroundColor White
Write-Host "  ╠══════════════════╬═══════════════════════════════════════════════╬═══════════════════════════╬══════════════╬══════════╣" -ForegroundColor White

foreach ($row in $Script:AuditResults) {
    $color = switch ($row.Result) {
        "FAIL"    { "Red" }
        "PARTIAL" { "Yellow" }
        "PASS"    { "Green" }
        Default   { "White" }
    }
    
    # Render row with a 45-character wide TEST column
    Write-Host "  ║ " -NoNewline -ForegroundColor White
    Write-Host ("{0,-16}" -f $row.Domain) -NoNewline -ForegroundColor $color
    Write-Host " ║ " -NoNewline -ForegroundColor White
    Write-Host ("{0,-45}" -f $row.Test) -NoNewline -ForegroundColor $color
    Write-Host " ║ " -NoNewline -ForegroundColor White
    Write-Host ("{0,-25}" -f $row.API) -NoNewline -ForegroundColor $color
    Write-Host " ║ " -NoNewline -ForegroundColor White
    Write-Host ("{0,-12}" -f $row.Sensitivity) -NoNewline -ForegroundColor $color
    Write-Host " ║ " -NoNewline -ForegroundColor White
    Write-Host ("{0,-8}" -f $row.Result) -NoNewline -ForegroundColor $color
    Write-Host " ║" -ForegroundColor White
}

Write-Host "  ╚══════════════════╩═══════════════════════════════════════════════╩═══════════════════════════╩══════════════╩══════════╝" -ForegroundColor White

# --- Summary Block ---
$failCount = ($Script:AuditResults | Where-Object { $_.Result -eq "FAIL" }).Count
$partialCount = ($Script:AuditResults | Where-Object { $_.Result -eq "PARTIAL" }).Count
$passCount = ($Script:AuditResults | Where-Object { $_.Result -eq "PASS" }).Count

Write-Host "`n  AUDIT SUMMARY:" -ForegroundColor Cyan
if ($failCount -eq 0 -and $partialCount -eq 0) {
    Write-Host "  [+] Device is hardened. No exposures detected." -ForegroundColor Green
} else {
    Write-Host "    [] PASSES   : $passCount" -ForegroundColor Green
    Write-Host "   [!] FLAGS    : $partialCount" -ForegroundColor Yellow
    Write-Host "  [!!] FAILURES : $failCount" -ForegroundColor Red
}
Write-Host ""
