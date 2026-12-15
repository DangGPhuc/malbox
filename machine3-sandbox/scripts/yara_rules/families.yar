rule MalBox_Family_Brbbot
{
    meta:
        description = "Detects Brbbot HTTP C2 backdoor based on embedded configuration and runtime artifact strings combined with Windows PE structure"
        author = "MalBox"
        family = "Brbbot"
        category = "Backdoor / HTTP Bot"
        severity = "high"
    strings:
        $cfg_file = "brbconfig.tmp" ascii wide
        $cfg_res = "CONFIG" ascii wide
        $ua_ie8 = "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)" ascii wide
        $run_key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $api_crypt1 = "CryptDeriveKey" ascii
        $api_crypt2 = "CryptDecrypt" ascii
        $api_http = "HttpSendRequestA" ascii
    condition:
        uint16(0) == 0x5A4D and
        (
            ($cfg_file and $cfg_res and ($api_crypt1 or $api_crypt2 or $api_http)) or
            ($cfg_file and $ua_ie8 and $run_key)
        )
}

rule MalBox_Packer_UPX
{
    meta:
        description = "Detects UPX packed PE section headers"
        author = "MalBox"
        family = "UPX"
        category = "Packer"
        severity = "info"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_sig = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and (($upx0 and $upx1) or $upx_sig)
}

rule MalBox_Family_AsyncRAT_DotNet
{
    meta:
        description = "Detects AsyncRAT .NET client markers (configuration and C2 field strings)"
        author = "MalBox"
        family = "AsyncRAT"
        category = "RAT"
        severity = "high"
    strings:
        $s1 = "AsyncRAT" ascii wide nocase
        $s2 = "Pastebin" ascii wide
        $s3 = "AntiAnalysis" ascii wide
        $s4 = "ActivatePong" ascii wide
        $s5 = "Select * from AntivirusProduct" ascii wide
    condition:
        uint16(0) == 0x5A4D and $s1 and 2 of ($s2, $s3, $s4, $s5)
}

rule MalBox_Family_CobaltStrike_Beacon
{
    meta:
        description = "Detects multiple documented Cobalt Strike Beacon configuration/named-pipe string artifacts"
        author = "MalBox"
        family = "CobaltStrike"
        category = "Post-Exploitation / Beacon"
        severity = "high"
    strings:
        $s1 = "%d is an x86 process (can't inject x64 content)" ascii wide
        $s2 = "%s (admin)" ascii
        $s3 = "\\\\.\\pipe\\msagent_" ascii wide
        $s4 = "\\\\.\\pipe\\postex_" ascii wide
        $s5 = "ReflectiveLoader" ascii
        $s6 = "beacon.dll" ascii wide
        $s7 = "beacon.x64.dll" ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of ($s*)
}

rule MalBox_Family_Meterpreter_Payload
{
    meta:
        description = "Detects Metasploit Meterpreter reflective loader and core extension artifacts"
        author = "MalBox"
        family = "Meterpreter"
        category = "Post-Exploitation / Implant"
        severity = "high"
    strings:
        $m1 = "metsrv.dll" ascii wide nocase
        $m2 = "ext_server_stdapi" ascii wide
        $m3 = "ReflectiveLoader" ascii
        $m4 = "core_loadlib" ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of ($m*)
}

rule MalBox_Family_Mimikatz
{
    meta:
        description = "Detects Mimikatz credential dumping module and banner strings"
        author = "MalBox"
        family = "Mimikatz"
        category = "Credential Access"
        severity = "high"
    strings:
        $k1 = "gentilkiwi" ascii wide nocase
        $k2 = "sekurlsa::" ascii wide
        $k3 = "lsadump::" ascii wide
        $k4 = "kerberos::" ascii wide
        $k5 = "Benjamin DELPY" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of ($k*)
}

rule MalBox_Family_XMRig_Miner
{
    meta:
        description = "Detects XMRig cryptocurrency miner Stratum/RandomX protocol strings"
        author = "MalBox"
        family = "XMRig"
        category = "Cryptominer"
        severity = "high"
    strings:
        $x1 = "xmrig" ascii wide nocase
        $x2 = "randomx" ascii wide nocase
        $x3 = "donate-level" ascii wide
        $x4 = "mining.submit" ascii wide
        $x5 = "stratum+tcp://" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of ($x*)
}

rule MalBox_Family_WannaCry_Ransomware
{
    meta:
        description = "Detects WannaCry ransomware kill-switch/ransom note/extension artifacts"
        author = "MalBox"
        family = "WannaCry"
        category = "Ransomware"
        severity = "critical"
    strings:
        $w1 = "WanaCrypt0r" ascii wide nocase
        $w2 = "WNcry@2ol7" ascii wide
        $w3 = ".WNCRY" ascii wide
        $w4 = "msg/m_english.wnry" ascii wide
        $w5 = "tasksche.exe" ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of ($w*)
}
