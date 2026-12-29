/*
 * FileShield Educational YARA Rules - Suspicious Script Patterns
 *
 * IMPORTANT:
 * Heuristic matches indicate patterns worthy of analyst review.
 * Legitimate administrative scripts, build tools, or documentation can
 * trigger these rules. They are NOT definitive proof of malware.
 */

rule Heuristic_Encoded_PowerShell_Command
{
    meta:
        description = "Contains PowerShell encoded-command or download-cradle string patterns often abused in scripts."
        category = "script_heuristic"
        severity = "medium"
        heuristic = "true"
    strings:
        $ps_enc1 = "powershell -enc" nocase ascii wide
        $ps_enc2 = "-EncodedCommand" nocase ascii wide
        $b64 = "FromBase64String" nocase ascii wide
        $dl1 = "DownloadString(" nocase ascii wide
        $dl2 = "Invoke-Expression" nocase ascii wide
    condition:
        2 of them
}

rule Heuristic_Obfuscated_JavaScript_Loader
{
    meta:
        description = "JavaScript combines dynamic execution (eval/Function) with decoding or Windows scripting host objects."
        category = "script_heuristic"
        severity = "medium"
        heuristic = "true"
    strings:
        $eval = "eval(" ascii
        $func = "new Function(" ascii
        $atob = "atob(" ascii
        $wsh = "WScript.Shell" nocase ascii
        $ax = "ActiveXObject" nocase ascii
        $char = "String.fromCharCode" ascii
    condition:
        ($eval or $func) and ($atob or $wsh or $ax or $char)
}

rule Heuristic_Python_Dynamic_Exec_And_Network
{
    meta:
        description = "Python script combines dynamic code execution or deserialization with subprocess/network modules."
        category = "script_heuristic"
        severity = "medium"
        heuristic = "true"
    strings:
        $exec = "exec(" ascii
        $eval = "eval(" ascii
        $b64 = "base64.b64decode" ascii
        $pickle = "pickle.loads" ascii
        $sub = "subprocess.Popen" ascii
        $sock = "socket.socket" ascii
        $url = "urllib.request" ascii
    condition:
        ($exec or $eval or $pickle) and ($b64 or $sub or $sock or $url)
}
