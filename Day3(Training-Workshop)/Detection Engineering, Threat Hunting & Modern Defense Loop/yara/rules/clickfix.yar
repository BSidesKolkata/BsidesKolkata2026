rule ClickFix_Lure_Page
{
    meta:
        description = "Fake CAPTCHA page that copies a command to the clipboard and tells the user to press Win+R"
        author = "ClickFix workshop"
        mitre = "T1204.004"
        scope = "Browser caches, proxy captures, downloaded HTML"
    strings:
        $clip1 = "navigator.clipboard.writeText" ascii nocase
        $clip2 = "execCommand(\"copy\")" ascii nocase
        $clip3 = "execCommand('copy')" ascii nocase
        $ui1 = "Windows + R" ascii nocase
        $ui2 = "Win+R" ascii nocase
        $ui3 = "CTRL + V" ascii nocase
        $ui4 = "I am not a robot" ascii nocase
        $ui5 = "Verify you are human" ascii nocase
        $ui6 = "Verification ID" ascii nocase
        $cmd1 = "powershell" ascii nocase
        $cmd2 = "mshta" ascii nocase
        $cmd3 = "powershell" base64
        $cmd4 = "mshta" base64
    condition:
        filesize < 2MB and any of ($clip*) and 2 of ($ui*) and any of ($cmd*)
}

rule ClickFix_Stage2_PowerShell_Stealer
{
    meta:
        description = "PowerShell that copies browser credential stores, archives them and uploads the archive"
        author = "ClickFix workshop"
        mitre = "T1555.003, T1560.001, T1041"
        scope = "Script files, PowerShell 4104 exports, transcripts"
    strings:
        $b1 = "Login Data" ascii wide nocase
        $b2 = "Local State" ascii wide nocase
        $b3 = "Network\\Cookies" ascii wide nocase
        $c1 = "Compress-Archive" ascii wide nocase
        $n1 = "Invoke-RestMethod" ascii wide nocase
        $n2 = "Invoke-WebRequest" ascii wide nocase
        $n3 = "UploadFile" ascii wide nocase
        $m1 = "-Method Post" ascii wide nocase
        $p1 = "CurrentVersion\\Run" ascii wide nocase
        $p2 = "Register-ScheduledTask" ascii wide nocase
        $p3 = "schtasks" ascii wide nocase
        $e1 = "Add-MpPreference" ascii wide nocase
    condition:
        filesize < 1MB and 2 of ($b*) and $c1 and any of ($n*) and ($m1 or $n3) and (any of ($p*) or $e1)
}

rule ClickFix_Command_In_Memory
{
    meta:
        description = "Fake-CAPTCHA wording next to a download-and-execute one-liner, as found in a live shell's memory"
        author = "ClickFix workshop"
        mitre = "T1204.004, T1059.001"
        scope = "Process memory of powershell.exe, pwsh.exe, mshta.exe"
    strings:
        $r1 = "I am not a robot" ascii wide nocase
        $r2 = "reCAPTCHA" ascii wide nocase
        $r3 = "Verification ID" ascii wide nocase
        $d1 = "| iex" ascii wide nocase
        $d2 = "Invoke-Expression" ascii wide nocase
        $d3 = "DownloadString" ascii wide nocase
        $d4 = "iwr http" ascii wide nocase
    condition:
        any of ($r*) and any of ($d*)
}