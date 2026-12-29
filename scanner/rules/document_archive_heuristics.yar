/*
 * FileShield Educational YARA Rules - Document & Archive Indicators
 *
 * IMPORTANT:
 * Embedded actions or scripts in documents can occasionally be legitimate.
 * Always evaluate findings together with document source and context.
 */

rule Heuristic_PDF_Embedded_Script_Or_Launch
{
    meta:
        description = "PDF contains active JavaScript, Launch, or OpenAction keywords that warrant static inspection."
        category = "pdf_heuristic"
        severity = "medium"
        heuristic = "true"
    strings:
        $pdf = "%PDF-"
        $js1 = "/JavaScript" ascii
        $js2 = "/JS" ascii
        $oa = "/OpenAction" ascii
        $aa = "/AA" ascii
        $launch = "/Launch" ascii
        $emb = "/EmbeddedFile" ascii
    condition:
        $pdf at 0 and ($launch or ($js1 and ($oa or $aa)) or ($js2 and $emb))
}

rule Heuristic_Suspicious_Persistence_Strings
{
    meta:
        description = "File references Windows autorun registry keys or scheduled task creation commands."
        category = "persistence_heuristic"
        severity = "low"
        heuristic = "true"
    strings:
        $run1 = "CurrentVersion\\Run" nocase ascii wide
        $run2 = "schtasks /create" nocase ascii wide
        $run3 = "HKCU\\Software\\Microsoft\\Windows" nocase ascii wide
        $run4 = "vssadmin delete shadows" nocase ascii wide
    condition:
        any of them
}
