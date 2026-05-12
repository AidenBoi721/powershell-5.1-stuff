# audits.ps1

$Signature = @"
using System;
using System.Runtime.InteropServices;

public class UltraAudit {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);
    
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern uint LsaOpenPolicy(IntPtr SystemName, ref LSA_OBJECT_ATTRIBUTES ObjectAttributes, uint DesiredAccess, out IntPtr PolicyHandle);

    [StructLayout(LayoutKind.Sequential)]
    public struct LSA_OBJECT_ATTRIBUTES { public uint Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
}
"@

# Standard Add-Type (Works perfectly with dot-sourcing)
if (-not ("UltraAudit" -as [type])) {
    Add-Type -TypeDefinition $Signature
}

function New-AuditResult {
    param($Domain, $Test, $API, $Sensitivity, $Err, $Result)
    return [PSCustomObject]@{
        Domain      = $Domain
        Test        = $Test
        API         = $API
        Sensitivity = $Sensitivity
        Win32Err    = $Err
        Result      = $Result
    }
}

# --- Audit Functions ---

function Audit-LSA {
    $lsaAttr = New-Object UltraAudit+LSA_OBJECT_ATTRIBUTES
    $lsaAttr.Length = [System.Runtime.InteropServices.Marshal]::SizeOf($lsaAttr)
    $lsaH = [IntPtr]::Zero
    $res = [UltraAudit]::LsaOpenPolicy([IntPtr]::Zero, [ref]$lsaAttr, 0x00000001, [ref]$lsaH)
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    New-AuditResult "Identity" "LSA Policy Query" "advapi32!LsaOpenPolicy" "Critical" $res $status
}

function Audit-SAMFile {
    $path = "C:\Windows\System32\config\SAM"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    New-AuditResult "Filesystem" "SAM Hive File" "CreateFile" "Critical" $err $status
}

# 1. Check for access to the Shadow Copy Volume (VSS Backup Data)
function Audit-ShadowVolume {
    # Testing access to the device path for the first shadow copy
    $path = "\\.\HarddiskVolumeShadowCopy1"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Backup" "Shadow Volume Access" "CreateFile" "Critical" $err $status
}

# 2. Check for access to the Local Security Authority (LSA) config directory
function Audit-LSADirectory {
    $path = "C:\Windows\System32\LSA"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Identity" "LSA Config Directory" "CreateFile" "High" $err $status
}

# 3. Check for access to the Boot Configuration Data (BCD) system file
function Audit-BCDFile {
    $path = "C:\Boot\BCD"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Kernel" "BCD System File" "CreateFile" "High" $err $status
}

function Audit-LSABackup {
    # If a system backup has occurred, this file often contains the secrets of the machine
    $path = "C:\Windows\System32\config\RegBack\SECURITY"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Identity" "LSA Hive Backup File (RegBack)" "CreateFile" "Critical" $err $status
}

# 2. Check for access to the Windows Biometric Service (Hello) Databases
# This folder stores the encrypted templates for facial recognition and fingerprints
function Audit-BiometricDatabase {
    $path = "C:\Windows\System32\WinBioDatabase"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Secrets" "Windows Hello Biometric Database" "CreateFile" "High" $err $status
}

# 3. Check for access to the Diagnostic Data Store (Telemetry)
# Telemetry logs can contain snippets of window titles, process names, and typed URLs
function Audit-TelemetryLogs {
    $path = "C:\ProgramData\Microsoft\Diagnosis\EventTranscript"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Privacy" "Diagnostic Event Transcript Storage" "CreateFile" "Medium" $err $status
}

# 4. Check for access to the Protected Storage Service
# Legacy storage for passwords used by older versions of IE and Outlook
function Audit-ProtectedStorage {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SECURITY\Policy\Secrets", 0, 0x20019, [ref]$regH)
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Secrets" "Legacy Protected Storage Secrets" "RegOpenKeyEx" "Critical" $res $status
}

# 5. Check for access to Windows Defender Advanced Threat Protection (ATP) Config
function Audit-DefenderATPConfig {
    $path = "C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\Configuration"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Security" "Defender ATP (EDR) Local Configuration" "CreateFile" "High" $err $status
}

# 1. Check for access to the SAM Hive Backup
# While we checked the live hive, the RegBack folder often has looser ACLs on older builds.
function Audit-SAMBackup {
    $path = "C:\Windows\System32\config\RegBack\SAM"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Secrets" "SAM Hive Backup (RegBack)" "CreateFile" "Critical" $err $status
}

# 2. Check for access to the Windows Hello Face/Biometric Container
# This folder contains the underlying templates used for biometric authentication.
function Audit-BiometricTemplates {
    $path = "C:\Windows\System32\WinBioDatabase"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Identity" "Biometric Template Database" "CreateFile" "High" $err $status
}

# 3. Check for access to the Physical Memory Device (Kernel Ping)
# Accessing \Device\PhysicalMemory would allow a user to read/write directly to RAM.
function Audit-PhysicalMemory {
    $path = "\\.\PhysicalMemory"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Kernel" "Raw Physical Memory Interface" "CreateFile" "Critical" $err $status
}

# 4. Check for access to the Boot Configuration Data (BCD) via Device Path
# Bypassing the registry to see if the raw BCD device is mountable.
function Audit-BCDDevice {
    $path = "\\.\BootPartition"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Hardware" "Boot Partition Raw Access" "CreateFile" "High" $err $status
}

# 5. Check for access to DPAPI Machine Keys
# Machine keys are used for system-level encryption; unprivileged access is a major failure.
function Audit-DPAPIMachineKeys {
    $path = "C:\Windows\System32\Microsoft\Protect\S-1-5-18"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Crypto" "DPAPI Machine Master Keys" "CreateFile" "Critical" $err $status
}

# 6. Check for access to the Cryptographic Services Root Keys
# These keys underpin the identity and trust for the entire OS.
function Audit-CryptoMachineRSA {
    $path = "C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Crypto" "RSA Machine Key Storage" "CreateFile" "Critical" $err $status
}

# 7. Check for access to the Microsoft Defender EDR Configuration
# Pinging the configuration directory for the EDR/AV engine.
function Audit-DefenderEDR {
    $path = "C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\Configuration"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Security" "Defender EDR Configuration" "CreateFile" "High" $err $status
}

# 8. Check for access to Kerberos Key Distribution Center (KDC) Config
# Relevant mostly on domain controllers, but sensitive on workstations as well.
function Audit-KerberosKDC {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SYSTEM\CurrentControlSet\Services\Kdc", 0, 0x20019, [ref]$regH)
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Network" "Kerberos KDC Configuration" "RegOpenKeyEx" "High" $res $status
}

# 1. Check for access to the Windows Update logs (ETL Files)
# These often contain detailed system environment info that can be used for reconnaissance.
function Audit-WindowsUpdateLogs {
    $path = "C:\Windows\Logs\WindowsUpdate"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "System" "Windows Update ETL Logs" "CreateFile" "Low" $err $status
}

# 2. Check for access to the PowerShell Module Analysis Cache
# Can reveal installed security modules or custom scripts used by admins.
function Audit-PSModuleCache {
    $path = "$env:LOCALAPPDATA\Microsoft\Windows\PowerShell\ModuleAnalysisCache"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Data Leak" "PS Module Analysis Cache" "CreateFile" "Medium" $err $status
}

# 3. Check for access to the Cryptographic Key Isolation Service
# This service handles private keys; unprivileged "pings" to its pipe are high-risk.
function Audit-KeyIsolation {
    $path = "\\.\pipe\keysvc"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Crypto" "Key Isolation Service Pipe" "CreateFile" "High" $err $status
}

# 4. Check for access to the Cryptographic Machine Keys (Key Storage Provider)
function Audit-MachineKeysKSP {
    $path = "C:\ProgramData\Microsoft\Crypto\Keys"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Crypto" "Machine KSP Key Storage" "CreateFile" "Critical" $err $status
}

# 5. Check for access to the Device Setup Manager logs
# Can reveal hardware IDs and serial numbers of connected sensitive devices (HSMs, Yubikeys).
function Audit-DeviceSetupLogs {
    $path = "C:\Windows\inf\setupapi.dev.log"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Hardware" "Device Setup Manager Logs" "CreateFile" "Medium" $err $status
}

# 1. Identity Deep-Dive: Enumerating Account Rights
# Since LSA Policy Query failed, check if we can enumerate account privileges directly.
function Audit-LSAAccountEnum {
    $lsaAttr = New-Object UltraAudit+LSA_OBJECT_ATTRIBUTES
    $lsaAttr.Length = [System.Runtime.InteropServices.Marshal]::SizeOf($lsaAttr)
    $lsaH = [IntPtr]::Zero
    # 0x00000100 is POLICY_VIEW_LOCAL_INFORMATION
    $res = [UltraAudit]::LsaOpenPolicy([IntPtr]::Zero, [ref]$lsaAttr, 0x00000100, [ref]$lsaH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Identity" "LSA Local Info Policy Access" "advapi32!LsaOpenPolicy" "High" $res $status
}

# 2. Forensics Deep-Dive: SetupAPI History
# Since Device Setup Logs failed, check for the older SetupAPI logs which contain driver paths.
function Audit-SetupAPI {
    $path = "C:\Windows\inf\setupapi.offline.log"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Forensics" "SetupAPI Offline Logs" "CreateFile" "Medium" $err $status
}

# 3. PowerShell Deep-Dive: Global Transcript Logs
# Since the Analysis Cache is open, check if the admin turned on Transcripts globally.
function Audit-PSTranscripts {
    $path = "C:\ProgramData\PowerShell\Transcripts"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Data Leak" "Global PowerShell Transcripts" "CreateFile" "Critical" $err $status
}

# 4. Identity Deep-Dive: SAM Backup Registry Keys
# Checking if we can reach the SAM keys via the SOFTWARE hive's SAM mapping.
function Audit-SAMRegistryMapping {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Perflib", 0, 0x20019, [ref]$regH)
    # This path is often misconfigured to allow unprivileged users to read system performance data
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Registry" "System Performance Registry Keys" "RegOpenKeyEx" "Low" $res $status
}

# 5. Forensics Deep-Dive: PNP Device Configuration Registry
# If the logs are open, check if the hardware database in the registry is too.
function Audit-PNPRegistry {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SYSTEM\CurrentControlSet\Enum", 0, 0x20019, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Hardware" "PNP Device Enumeration Registry" "RegOpenKeyEx" "High" $res $status
}

# 6. Kernel Deep-Dive: Access to the Driver Information DB
function Audit-DriverDatabase {
    $path = "C:\Windows\System32\DriverStore\drvindex.dat"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "System" "PNP Driver Index File" "CreateFile" "Medium" $err $status
}

# 1. Identity Deep-Dive: Enumerating LSA Rights (Account Rights)
# Since the general Policy Query failed, let's see if we can read Account Rights specifically.
function Audit-LSAAccountRights {
    $lsaAttr = New-Object UltraAudit+LSA_OBJECT_ATTRIBUTES
    $lsaAttr.Length = [System.Runtime.InteropServices.Marshal]::SizeOf($lsaAttr)
    $lsaH = [IntPtr]::Zero
    # 0x0010 is POLICY_LOOKUP_NAMES
    $res = [UltraAudit]::LsaOpenPolicy([IntPtr]::Zero, [ref]$lsaAttr, 0x0010, [ref]$lsaH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Identity" "LSA Account Rights Lookup" "advapi32!LsaOpenPolicy" "High" $res $status
}

# 2. Forensics Deep-Dive: INF/Driver Source Paths
# If SetupAPI logs are readable, the driver repository might be as well.
function Audit-DriverRepository {
    $path = "C:\Windows\System32\DriverStore\FileRepository"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Forensics" "Driver Repository Access" "CreateFile" "Medium" $err $status
}

# 3. Data Leak Deep-Dive: PowerShell Module Definitions
# Since the Analysis Cache failed, let's see if we can read the actual module source code.
function Audit-PSModuleSource {
    $path = "C:\Windows\System32\WindowsPowerShell\v1.0\Modules"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Data Leak" "System PS Module Source" "CreateFile" "High" $err $status
}

# 4. Identity Deep-Dive: LSA Security Options in Registry
# This checks if we can read the LSA's operational security configuration.
function Audit-LSARegistryConfig {
    $regH = [IntPtr]::Zero
    # Use 0x1 (KEY_QUERY_VALUE) to be less invasive and avoid the [ERROR]
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SYSTEM\CurrentControlSet\Control\Lsa", 0, 0x1, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Registry" "LSA Security Config" "RegOpenKeyEx" "High" $res $status
}

# 5. Forensics Deep-Dive: Windows USB/Device History in Registry
# A more robust version of the PNP check using Query permissions.
function Audit-USBDeviceHistory {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SYSTEM\CurrentControlSet\Enum\USB", 0, 0x1, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Hardware" "USB Device Enumeration" "RegOpenKeyEx" "High" $res $status
}

# 6. Data Leak Deep-Dive: Cryptographic Service Provider (CSP) Logs
# These logs can contain info on failed crypto operations or key usage.
function Audit-CSPLogs {
    $path = "C:\Windows\System32\Microsoft\Protect\S-1-5-18\User"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Crypto" "CSP System User Logs" "CreateFile" "High" $err $status
}

# 1. Identity: LSA Secret Metadata (Non-Value)
# Since the LSA Policy is open, check if we can see the names of cached secrets 
# (without seeing the values), which reveals what services are installed.
function Audit-LSASecretNames {
    $lsaAttr = New-Object UltraAudit+LSA_OBJECT_ATTRIBUTES
    $lsaAttr.Length = [System.Runtime.InteropServices.Marshal]::SizeOf($lsaAttr)
    $lsaH = [IntPtr]::Zero
    # 0x00000001 is POLICY_VIEW_LOCAL_INFORMATION (more specific than previous tests)
    $res = [UltraAudit]::LsaOpenPolicy([IntPtr]::Zero, [ref]$lsaAttr, 0x00000001, [ref]$lsaH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Identity" "LSA Policy View Local Info" "advapi32!LsaOpenPolicy" "High" $res $status
}

# 2. Forensics: User Device Connectivity History (Registry)
# Since the text logs are failing, check the direct registry mapping for USB devices.
# Using KEY_READ (0x20019) to verify if the hardware history is exposed to user-mode.
function Audit-USBRegHistory {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SYSTEM\CurrentControlSet\Enum\USBSTOR", 0, 0x20019, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Hardware" "USBSTOR Registry Access" "RegOpenKeyEx" "High" $res $status
}

# 3. Data Leak: PowerShell Script Block Logging (Registry)
# Since the Analysis Cache is open, check if the system is recording all executed code 
# to the Event Log, which often captures passwords passed in the CLI.
function Audit-PSScriptBlockLogging {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", 0, 0x20019, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Security" "PS ScriptBlock Logging Policy" "RegOpenKeyEx" "Medium" $res $status
}

# 4. System: Windows Setup 'Panther' Logs
# SetupAPI failures suggest other setup logs in the Panther directory might be open.
# These often contain domain join info and local account setup details.
function Audit-PantherLogs {
    $path = "C:\Windows\Panther\setupact.log"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "System" "Windows Setup Activity Logs" "CreateFile" "Medium" $err $status
}

# 5. Secrets: DPAPI Backup Keys (Registry)
# The Data Protection API often backs up keys to the registry. 
# Accessibility here is a critical escalation path for decrypting browser/vault data.
function Audit-DPAPIBackupKeys {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SOFTWARE\Microsoft\Cryptography\Protect\Providers\df9d8cd0-1501-11d1-8c7a-00c04fc297eb", 0, 0x20019, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Crypto" "DPAPI Backup Key Registry" "RegOpenKeyEx" "Critical" $res $status
}

# 6. Network: RDP Connection History (System Wide)
# Checking if the system-wide RDP history is readable, revealing previous targets or administrative IPs.
function Audit-RDPHistory {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SOFTWARE\Microsoft\Terminal Server Client\Default", 0, 0x20019, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Network" "System RDP Connection History" "RegOpenKeyEx" "Medium" $res $status
}

# 1. Identity: LSA Extension Clients
# Since the LSA Policy is open, check if we can see which third-party SSPs are loaded.
function Audit-LSAPackages {
    $regH = [IntPtr]::Zero
    # 0x1 = KEY_QUERY_VALUE (Minimalist 'ping')
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SYSTEM\CurrentControlSet\Control\Lsa\OSConfig", 0, 0x1, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Identity" "LSA OSConfig Packages Access" "RegOpenKeyEx" "High" $res $status
}

# 2. Forensics: Mounted Devices History
# This key tracks every drive letter and volume ID ever assigned to the system.
function Audit-MountedDevices {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SYSTEM\MountedDevices", 0, 0x1, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Forensics" "Mounted Devices History" "RegOpenKeyEx" "Medium" $res $status
}

# 3. System: Session Manager Environment
# This can reveal system-wide environment variables, sometimes containing API keys or paths.
function Audit-SessionEnv {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SYSTEM\CurrentControlSet\Control\Session Manager\Environment", 0, 0x1, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "System" "Session Manager Environment" "RegOpenKeyEx" "Low" $res $status
}

# 4. Data Leak: AppInit DLLs (Persistence Ping)
# If this is readable, you can see which DLLs are globally injected into every process.
function Audit-AppInitDLLs {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", 0, 0x1, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Persistence" "AppInit DLLs Configuration" "RegOpenKeyEx" "High" $res $status
}

# 5. Secrets: WDigest Password Caching
# Checks if the legacy WDigest provider is enabled (which stores passwords in plain text in memory).
function Audit-WDigestSetting {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SYSTEM\CurrentControlSet\Control\Lsa\Security Packages\WDigest", 0, 0x1, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Identity" "WDigest Plain-Text Caching" "RegOpenKeyEx" "Critical" $res $status
}

# 6. Network: SMB Server Configuration
# Checking if unprivileged users can read the SMB server settings (e.g., signing requirements).
function Audit-SMBConfig {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([UltraAudit]::HKLM, "SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", 0, 0x1, [ref]$regH)
    
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Network" "SMB Server Parameters" "RegOpenKeyEx" "Medium" $res $status
}

# 1. Identity: LSA Global Options (Registry)
# Checking if 'LimitBlankPasswordUse' or 'AuditLevel' are readable, 
# which reveals the authentication hardening state.
function Audit-LSAGlobalOptions {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([IntPtr]0x80000002, "SYSTEM\CurrentControlSet\Control\Lsa", 0, 0x1, [ref]$regH)
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Identity" "LSA Global Security Options" "RegOpenKeyEx" "High" $res $status
}

# 2. Forensics: Recent App Execution (UserAssist)
# Pinging the registry keys that track every GUI application run by users.
function Audit-UserAssist {
    $regH = [IntPtr]::Zero
    # Pinging the User-specific branch via HKEY_USERS (if accessible)
    $res = [UltraAudit]::RegOpenKeyEx([IntPtr]0x80000003, "Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist", 0, 0x1, [ref]$regH)
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Forensics" "UserAssist Execution History" "RegOpenKeyEx" "Medium" $res $status
}

# 3. Data Leak: Windows Update 'ReportingEvents' Log
# A text-based log that often leaks information about pending patches and system health.
function Audit-ReportingEvents {
    $path = "C:\Windows\SoftwareDistribution\ReportingEvents.log"
    $fileH = [UltraAudit]::CreateFile($path, [uint32]2147483648, 0x1, [IntPtr]::Zero, 0x3, 0, [IntPtr]::Zero)
    $err = if ($fileH -eq -1) { [System.Runtime.InteropServices.Marshal]::GetLastWin32Error() } else { 0 }
    $status = if ($err -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "System" "Update Reporting Events Log" "CreateFile" "Low" $err $status
}

# 4. Identity: WDigest Credential Caching Status
# WDigest is the most common target for Mimikatz. Checking if the 'UseLogonCredential' 
# setting is visible reveals if passwords are being held in cleartext.
function Audit-WDigestCacheConfig {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([IntPtr]0x80000002, "SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", 0, 0x1, [ref]$regH)
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Secrets" "WDigest Cache Configuration" "RegOpenKeyEx" "Critical" $res $status
}

# 5. Security: Defender Exclusion List (Recon)
# Checking if the registry key containing Defender exclusions is readable. 
# This is a huge FAIL if open, as it tells attackers where to hide files.
function Audit-DefenderExclusions {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([IntPtr]0x80000002, "SOFTWARE\Microsoft\Windows Defender\Exclusions", 0, 0x1, [ref]$regH)
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Security" "Defender Exclusion Registry" "RegOpenKeyEx" "High" $res $status
}

# 6. Forensics: USB History (Device Discovery)
# Checking the 'Properties' subkey of USB devices which can contain timestamps.
function Audit-USBProperties {
    $regH = [IntPtr]::Zero
    $res = [UltraAudit]::RegOpenKeyEx([IntPtr]0x80000002, "SYSTEM\CurrentControlSet\Enum\USB\VID_0000&PID_0000", 0, 0x1, [ref]$regH)
    # Note: Using a generic/null VID to 'ping' the parent container permissions
    $status = if ($res -eq 0) { "FAIL" } else { "PASS" }
    return New-AuditResult "Hardware" "USB Device Property Access" "RegOpenKeyEx" "Medium" $res $status
}