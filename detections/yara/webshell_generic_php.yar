rule Generic_PHP_Webshell_Indicators {
    meta:
        description = "Detects suspicious PHP command execution combined with dynamic input parameters"
        author = "Vadlakonda Bhanu Teja"
        date = "2026-10-01"
        mitre_attack = "T1505.003"
        severity = "high"

    strings:
        $php_tag = "<?php" nocase
        $exec1 = "eval(" nocase
        $exec2 = "system(" nocase
        $exec3 = "shell_exec(" nocase
        $exec4 = "passthru(" nocase
        $input1 = "$_POST[" nocase
        $input2 = "$_GET[" nocase
        $input3 = "$_REQUEST[" nocase

    condition:
        $php_tag and (any of ($exec*)) and (any of ($input*))
}
