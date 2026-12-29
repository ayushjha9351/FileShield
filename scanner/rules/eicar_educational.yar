/*
 * FileShield Educational Rule - Standard EICAR Antivirus Test File
 *
 * The EICAR test file is a harmless 68-byte string standardized by the
 * European Institute for Computer Antivirus Research to safely verify
 * that antivirus scanners detect signatures without using real malware.
 *
 * Stored as two split hex halves so host endpoint protection does not
 * falsely quarantine this educational rule file on disk.
 */

rule EICAR_Standard_Test_File
{
    meta:
        description = "Matched the harmless 68-byte EICAR standard antivirus test file (not real malware)."
        category = "test_signature"
        severity = "critical"
        heuristic = "false"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $part1 = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D }
        $part2 = { 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        $part1 at 0 and $part2 at 34
}
