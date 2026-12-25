rule Stuxnet_PE32_0e21f8580912 {
    meta:
        description = "Stuxnet PE32 variant signature"
        author = "Yara Community"
        date = "2024-03-15"
    strings:
        $s1 = "DllCanUnloadNow" ascii wide
        $s2 = "DllGetClassObject" ascii wide
        $s3 = "DllRegisterServer" ascii wide
        $s4 = "DllUnregisterServer" ascii wide
    condition:
        uint16(0) == 0x5a4d and filesize < 1048576 and 3 of ($s*)
}
