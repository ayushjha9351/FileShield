/*
 * FileShield Educational YARA Rules - Windows PE Heuristics
 *
 * IMPORTANT:
 * Many legitimate Windows utilities import process or registry APIs.
 * These heuristic rules highlight combinations worth manual inspection
 * and are NOT definitive proof of malicious intent.
 */

rule Heuristic_PE_Process_Injection_APIs
{
    meta:
        description = "PE file references multiple Windows APIs commonly used for remote process injection."
        category = "pe_heuristic"
        severity = "high"
        heuristic = "true"
    strings:
        $mz = "MZ"
        $api1 = "VirtualAllocEx" ascii wide
        $api2 = "WriteProcessMemory" ascii wide
        $api3 = "CreateRemoteThread" ascii wide
        $api4 = "OpenProcess" ascii wide
    condition:
        $mz at 0 and 3 of ($api*)
}

rule Heuristic_PE_Suspicious_Section_Names
{
    meta:
        description = "PE file contains section names associated with packers or crypters (e.g., UPX)."
        category = "pe_packer_heuristic"
        severity = "low"
        heuristic = "true"
    strings:
        $mz = "MZ"
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $aspack = ".aspack" ascii nocase
        $themida = ".themida" ascii nocase
    condition:
        $mz at 0 and any of ($upx0, $upx1, $aspack, $themida)
}
