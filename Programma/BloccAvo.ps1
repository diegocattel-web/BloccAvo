#requires -Version 5.1
<#
    BLOCCAVO
    Applica / Sblocca / Riattiva le restrizioni per gli account NON amministratori
    (es. "Studente") lasciando liberi gli amministratori (es. "Tecnico").

    Avvio: doppio clic su AVVIA_BloccAvo.cmd (chiede la password dell'amministratore).
    Nota: nel registro e in ProgramData resta il nome storico "GestioneLab", così i PC
    già configurati con la versione precedente vengono riconosciuti.
    Parametro -Test : carica solo le funzioni senza aprire la finestra (per prove).
#>
param([switch]$Test)

$ErrorActionPreference = 'Continue'

# =====================================================================
#  AVVIO: 64 bit + privilegi di amministratore
# =====================================================================
if (-not $Test) {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $ps64 = Join-Path $env:WinDir 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
        Start-Process $ps64 -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',"`"$PSCommandPath`"")
        exit
    }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        try {
            Start-Process powershell.exe -Verb RunAs -ErrorAction Stop -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',"`"$PSCommandPath`"")
        } catch {
            Add-Type -AssemblyName System.Windows.Forms
            [System.Windows.Forms.MessageBox]::Show("Per usare BloccAvo serve la password di un amministratore.", 'BloccAvo', 'OK', 'Warning') | Out-Null
        }
        exit
    }
}

Add-Type -AssemblyName System.Windows.Forms, System.Drawing, Microsoft.VisualBasic

# =====================================================================
#  PERCORSI E COSTANTI
# =====================================================================
$Script:Version     = '1.1.0'
$Script:ProgDir     = Split-Path -Parent $PSCommandPath
$Script:Root        = Split-Path -Parent $Script:ProgDir
$Script:LabsDir     = Join-Path $Script:Root 'Laboratori'
$Script:IniFile     = Join-Path $Script:Root 'impostazioni.ini'
$Script:Sys32       = Join-Path $env:WinDir 'System32'
$Script:GPU         = Join-Path $Script:Sys32 'GroupPolicyUsers'
$Script:GPUOff      = Join-Path $Script:Sys32 'GroupPolicyUsers_DISATTIVATO'
$Script:GPGlobal    = Join-Path $Script:Sys32 'GroupPolicy'
$Script:StateKey    = 'HKLM:\SOFTWARE\GestioneLab'
$Script:DataDir     = Join-Path $env:ProgramData 'GestioneLab'
$Script:SaferKey    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers'
$Script:StoreSid    = 'S-1-15-2-1609473798-1231923017-684268153-4268514328-882773646-2760585773-1760938157'   # identificativo fisso del Microsoft Store
$Script:AppxKey     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx'
$Script:NonAdminSid = 'S-1-5-32-545'
$Script:RegCseExt   = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F73-3407-48AE-BA88-E8213C6761F1}]'

# Tipi di file considerati "programmi" dal blocco (LNK e URL esclusi: i collegamenti devono funzionare)
$Script:ExeTypes = @('ADE','ADP','BAS','BAT','CHM','CMD','COM','CPL','CRT','EXE','HLP','HTA','INF','INS','ISP',
                     'JS','JSE','MSC','MSI','MSP','MST','OCX','PCD','PIF','REG','SCR','SHS','VB','VBE','VBS',
                     'WSC','WSF','WSH')

# Nomi comprensibili delle regole più comuni
$Script:FriendlyNames = @{
    'NoControlPanel'         = 'Blocca Pannello di controllo e Impostazioni'
    'NoChangingWallPaper'    = 'Impedisce di cambiare lo sfondo'
    'NoThemesTab'            = 'Blocca la scheda Temi'
    'NoSaveSettings'         = 'Non salva le modifiche al desktop all''uscita'
    'TaskbarLockAll'         = 'Blocca la barra delle applicazioni'
    'NoChangeStartMenu'      = 'Impedisce di modificare il menu Start'
    'DisallowRun'            = 'Blocca programmi specifici (elenco)'
    'NoDispAppearancePage'   = 'Blocca la pagina Aspetto'
    'NoColorChoice'          = 'Blocca la scelta dei colori'
    'NoDispBackgroundPage'   = 'Blocca la pagina Sfondo'
    'NoDispScrSavPage'       = 'Blocca la pagina Screen saver'
    'NoVisualStyleChoice'    = 'Blocca la scelta dello stile'
    'NoSizeChoice'           = 'Blocca la dimensione dei caratteri'
    'DisableRegistryTools'   = 'Blocca l''Editor del Registro'
    'DisableTaskMgr'         = 'Blocca Gestione attività'
    'ScreenSaveActive'       = 'Screen saver'
    'NoChangingMousePointers'= 'Blocca i puntatori del mouse'
    'NoChangingSoundScheme'  = 'Blocca la combinazione suoni'
    'DisableCMD'             = 'Blocca il Prompt dei comandi'
}

# =====================================================================
#  CATEGORIE DI BLOCCO (le spunte nella finestra)
#  Names   = nomi delle regole (Registry.pol) che appartengono alla categoria
#  Builtin = regole di base che il programma aggiunge da solo se la categoria è spuntata
# =====================================================================
$Script:PolExp  = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$Script:PolSys  = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'
$Script:PolAD   = 'Software\Microsoft\Windows\CurrentVersion\Policies\ActiveDesktop'
$Script:PolPers = 'Software\Policies\Microsoft\Windows\Personalization'
$Script:PolWSys = 'Software\Policies\Microsoft\Windows\System'
$Script:BrowserKeys  = @('Software\Policies\Google\Chrome', 'Software\Policies\Microsoft\Edge')
$Script:BrowserNames = @('ForceEphemeralProfiles', 'BrowserSignin', 'SyncDisabled', 'PasswordManagerEnabled',
                         'BrowserAddPersonEnabled', 'BrowserGuestModeEnabled')

$Script:Categories = @(
    [pscustomobject]@{ Id = 'Impostazioni'; Default = $true
        Label = 'Impostazioni e Pannello di controllo'
        Tip   = 'Gli studenti non possono aprire Impostazioni né il Pannello di controllo.'
        Names = @('NoControlPanel', 'SettingsPageVisibility')
        Builtin = @(, @($Script:PolExp, 'NoControlPanel', 1)) }
    [pscustomobject]@{ Id = 'Personalizzazione'; Default = $true
        Label = 'Sfondo, temi, colori, suoni, puntatori'
        Tip   = 'Blocca la personalizzazione: sfondo, temi, colori, screen saver, puntatori del mouse, suoni.'
        Names = @('NoChangingWallPaper', 'NoThemesTab', 'NoDispAppearancePage', 'NoColorChoice', 'NoDispBackgroundPage',
                  'NoDispScrSavPage', 'NoVisualStyleChoice', 'NoSizeChoice', 'ScreenSaveActive', 'NoChangingMousePointers',
                  'NoChangingSoundScheme', 'NoChangingLockScreen', 'NoChangingStartMenuBackground', 'NoChangingDesktopIcons')
        Builtin = @(@($Script:PolAD, 'NoChangingWallPaper', 1), @($Script:PolExp, 'NoThemesTab', 1),
                    @($Script:PolSys, 'NoDispAppearancePage', 1), @($Script:PolSys, 'NoColorChoice', 1),
                    @($Script:PolSys, 'NoDispBackgroundPage', 1), @($Script:PolSys, 'NoDispScrSavPage', 1),
                    @($Script:PolSys, 'NoVisualStyleChoice', 1), @($Script:PolSys, 'NoSizeChoice', 1),
                    @($Script:PolPers, 'NoChangingMousePointers', 1), @($Script:PolPers, 'NoChangingSoundScheme', 1)) }
    [pscustomobject]@{ Id = 'StartBarra'; Default = $true
        Label = 'Menu Start e barra delle applicazioni'
        Tip   = 'Impedisce di modificare il menu Start e di spostare o cambiare la barra delle applicazioni.'
        Names = @('TaskbarLockAll', 'NoChangeStartMenu', 'LockTaskbar', 'NoSetTaskbar')
        Builtin = @(@($Script:PolExp, 'TaskbarLockAll', 1), @($Script:PolExp, 'NoChangeStartMenu', 1)) }
    [pscustomobject]@{ Id = 'Desktop'; Default = $true
        Label = 'Desktop in sola lettura'
        Tip   = 'Sul Desktop non si possono creare, cancellare, rinominare o modificare icone e file. Le icone si aprono normalmente.'
        Names = @('NoSaveSettings')
        Builtin = @(, @($Script:PolExp, 'NoSaveSettings', 1)) }
    [pscustomobject]@{ Id = 'Strumenti'; Default = $true
        Label = 'Gestione attività, Registro, Prompt dei comandi'
        Tip   = 'Blocca Gestione attività, Editor del Registro e Prompt dei comandi (i file .bat/.cmd restano utilizzabili).'
        Names = @('DisableTaskMgr', 'DisableRegistryTools', 'DisableCMD')
        Builtin = @(@($Script:PolSys, 'DisableTaskMgr', 1), @($Script:PolSys, 'DisableRegistryTools', 1), @($Script:PolWSys, 'DisableCMD', 2)) }
    [pscustomobject]@{ Id = 'App'; Default = $true
        Label = 'Programmi non autorizzati (giochi, chiavette)'
        Tip   = "Gli studenti possono avviare solo i programmi in Windows e in Programmi, più le eccezioni del laboratorio.`r`nBlocca giochi come Roblox, programmi scaricati e programmi sulle chiavette."
        Names = @('DisallowRun', 'RestrictRun')
        Builtin = @() }
    [pscustomobject]@{ Id = 'Store'; Default = $true
        Label = 'App dal Microsoft Store'
        Tip   = "Gli studenti non possono installare app: per loro il Microsoft Store resta senza Internet."
        Names = @('RemoveWindowsStore')
        Builtin = @(@('Software\Policies\Microsoft\WindowsStore', 'RemoveWindowsStore', 1),
                    @($Script:PolExp, 'DisallowRun', 1),
                    @("$($Script:PolExp)\DisallowRun", '99', 'WinStore.App.exe')) }
    [pscustomobject]@{ Id = 'Browser'; Default = $true
        Label = 'Browser puliti (Chrome ed Edge)'
        Tip   = "Alla chiusura di Chrome ed Edge si cancellano cronologia, accessi ai siti, password e download.`r`nL'accesso ai siti con Google (Classroom, Drive...) funziona; non si può accedere con l'account`r`ndentro il browser né salvare password."
        Names = $Script:BrowserNames
        Builtin = @(foreach ($k in $Script:BrowserKeys) {
                        @($k, 'ForceEphemeralProfiles', 1), @($k, 'BrowserSignin', 0), @($k, 'SyncDisabled', 1),
                        @($k, 'PasswordManagerEnabled', 0), @($k, 'BrowserAddPersonEnabled', 0), @($k, 'BrowserGuestModeEnabled', 0)
                    }) }
    [pscustomobject]@{ Id = 'Siti'; Default = $true
        Label = 'Siti di giochi ed estensioni'
        Tip   = "In Chrome ed Edge blocca i siti dell'elenco del laboratorio (Strumenti -> Siti bloccati)`r`ne l'installazione di estensioni, che potrebbero servire ad aggirare il blocco."
        Names = @()
        Builtin = @(foreach ($k in $Script:BrowserKeys) { , @("$k\ExtensionInstallBlocklist", '1', '*') }) }
    [pscustomobject]@{ Id = 'PowerShell'; Default = $false
        Label = 'PowerShell'
        Tip   = "Blocca PowerShell agli studenti. Se la attivi, BloccAvo va avviato con`r`ntasto destro su AVVIA_BloccAvo -> Esegui come amministratore."
        Names = @()
        Builtin = @() }
    [pscustomobject]@{ Id = 'Altre'; Default = $true
        Label = 'Altre regole del laboratorio'
        Tip   = 'Le altre regole impostate sul PC Master, che non rientrano nelle voci precedenti.'
        Names = @()
        Builtin = @() }
)

function Get-DefaultCategories {
    $h = @{}
    foreach ($c in $Script:Categories) { $h[$c.Id] = [bool]$c.Default }
    return $h
}

function ConvertTo-CatList([hashtable]$Cats) {
    return [string[]]@($Script:Categories | ForEach-Object { "$($_.Id)=$(if ($Cats[$_.Id]) { 1 } else { 0 })" })
}

function ConvertFrom-CatList($Lines) {
    $h = Get-DefaultCategories
    foreach ($l in @($Lines)) {
        if ($l -match '^\s*([A-Za-z]+)\s*=\s*([01])\s*$' -and $h.ContainsKey($Matches[1])) { $h[$Matches[1]] = ($Matches[2] -eq '1') }
    }
    return $h
}

function Get-LabCategories([string]$LabDir) {
    $f = Join-Path $LabDir 'categorie.ini'
    if (-not (Test-Path -LiteralPath $f)) { return (Get-DefaultCategories) }
    return (ConvertFrom-CatList (Get-Content -LiteralPath $f -Encoding UTF8))
}

function Set-LabCategories([string]$LabDir, [hashtable]$Cats) {
    $f = Join-Path $LabDir 'categorie.ini'
    $lines = @('# Cosa bloccare in questo laboratorio (1 = blocca, 0 = lascia libero).',
               '# Si modifica dalle spunte nella finestra del programma.') + (ConvertTo-CatList $Cats)
    Set-Content -LiteralPath $f -Value $lines -Encoding UTF8 -ErrorAction Stop
}

function Get-CategorySummary([hashtable]$Cats) {
    $on = @($Script:Categories | Where-Object { $Cats[$_.Id] })
    return "$($on.Count) su $($Script:Categories.Count)"
}

function Get-EntryCategory($e) {
    if ($e.Key -ieq "$($Script:PolExp)\DisallowRun" -or $e.Key -ieq "$($Script:PolExp)\RestrictRun") { return 'App' }
    foreach ($k in $Script:BrowserKeys) {
        if ($e.Key -ieq "$k\URLBlocklist" -or $e.Key -ieq "$k\ExtensionInstallBlocklist") { return 'Siti' }
    }
    $n = $e.Name
    if ($n.StartsWith('**del.', 'OrdinalIgnoreCase')) { $n = $n.Substring(6) }
    elseif ($n.StartsWith('**soft.', 'OrdinalIgnoreCase')) { $n = $n.Substring(7) }
    foreach ($c in $Script:Categories) { if ($c.Names -contains $n) { return $c.Id } }
    return 'Altre'
}

function New-DwordEntry([string]$Key, [string]$Name, [int]$Value) {
    return [pscustomobject]@{ Key = $Key; Name = $Name; Type = 4; Data = [BitConverter]::GetBytes($Value) }
}

# Regole da mettere sul PC = regole del laboratorio delle categorie spuntate + regole di base mancanti
function Build-PolEntries($LabEntries, [hashtable]$Cats, [string[]]$Sites = @()) {
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($e in $LabEntries) { if ($Cats[(Get-EntryCategory $e)]) { $out.Add($e) } }
    # siti vietati del laboratorio, uguali per Chrome ed Edge (numerati da 1001 per non toccare altre regole)
    if ($Cats['Siti']) {
        foreach ($k in $Script:BrowserKeys) {
            $i = 1000
            foreach ($s in $Sites) {
                $i++
                $out.Add([pscustomobject]@{ Key = "$k\URLBlocklist"; Name = [string]$i; Type = 1; Data = [Text.Encoding]::Unicode.GetBytes($s + [char]0) })
            }
        }
    }
    foreach ($c in $Script:Categories) {
        if (-not $Cats[$c.Id]) { continue }
        foreach ($b in $c.Builtin) {
            $exists = $false
            foreach ($o in $out) { if ($o.Key -ieq $b[0] -and $o.Name -ieq $b[1]) { $exists = $true; break } }
            if ($exists) { continue }
            if ($b[2] -is [string]) {
                $out.Add([pscustomobject]@{ Key = $b[0]; Name = $b[1]; Type = 1; Data = [Text.Encoding]::Unicode.GetBytes($b[2] + [char]0) })
            } else { $out.Add((New-DwordEntry $b[0] $b[1] $b[2])) }
        }
    }
    return ,$out
}

function Get-EntriesSignature($Entries) {
    $parts = foreach ($e in $Entries) { "$($e.Key.ToLower())|$($e.Name.ToLower())|$($e.Type)|$([Convert]::ToBase64String([byte[]]$e.Data))" }
    return ((@($parts) | Sort-Object) -join "`n")
}

# =====================================================================
#  MESSAGGI (riquadro Dettagli nella finestra)
# =====================================================================
$Script:LogBox = $null
function Write-Log([string]$Text) {
    if ($Script:LogBox) {
        $Script:LogBox.AppendText($Text + "`r`n")
        if ($Script:Busy -and $Text -notmatch '^(\s|=|!)') { $Script:LblRegole.Text = $Text }
        [System.Windows.Forms.Application]::DoEvents()
    } else {
        Write-Host $Text
    }
}

function Show-Msg([string]$Text, [string]$Buttons = 'OK', [string]$Icon = 'Information') {
    if ($Icon -eq 'Error') { Open-Section 'Dettagli' }
    return [System.Windows.Forms.MessageBox]::Show($Text, 'BloccAvo', $Buttons, $Icon)
}

function Wait-UI([int]$Ms) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $Ms) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }
}

# =====================================================================
#  FILE Registry.pol (lettura / scrittura)
# =====================================================================
function Read-PolFile([string]$Path) {
    $entries = New-Object System.Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $Path)) { return ,$entries }
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 8) { return ,$entries }
    if ([BitConverter]::ToUInt32($b, 0) -ne 0x67655250) { throw "File di regole non valido: $Path" }
    $u = [Text.Encoding]::Unicode
    $p = 8
    while ($p + 2 -le $b.Length) {
        if ([BitConverter]::ToUInt16($b, $p) -ne 0x5B) { $p += 2; continue }   # '['
        $p += 2
        $s = $p; while ([BitConverter]::ToUInt16($b, $p) -ne 0) { $p += 2 }
        $key = $u.GetString($b, $s, $p - $s); $p += 4                           # null + ';'
        $s = $p; while ([BitConverter]::ToUInt16($b, $p) -ne 0) { $p += 2 }
        $name = $u.GetString($b, $s, $p - $s); $p += 4                          # null + ';'
        $type = [BitConverter]::ToUInt32($b, $p); $p += 6                       # dword + ';'
        $size = [BitConverter]::ToUInt32($b, $p); $p += 6                       # dword + ';'
        $data = New-Object byte[] $size
        if ($size -gt 0) { [Array]::Copy($b, $p, $data, 0, $size) }
        $p += $size + 2                                                         # dati + ']'
        $entries.Add([pscustomobject]@{ Key = $key; Name = $name; Type = [int]$type; Data = $data })
    }
    return ,$entries
}

function Write-PolFile([string]$Path, $Entries) {
    $u  = [Text.Encoding]::Unicode
    $ms = New-Object IO.MemoryStream
    $w  = New-Object IO.BinaryWriter($ms)
    $w.Write([uint32]0x67655250); $w.Write([uint32]1)
    foreach ($e in $Entries) {
        $w.Write($u.GetBytes('[' + $e.Key + [char]0 + ';' + $e.Name + [char]0 + ';'))
        $w.Write([uint32]$e.Type);        $w.Write($u.GetBytes(';'))
        $w.Write([uint32]$e.Data.Length); $w.Write($u.GetBytes(';'))
        if ($e.Data.Length -gt 0) { $w.Write([byte[]]$e.Data) }
        $w.Write($u.GetBytes(']'))
    }
    $w.Flush()
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [IO.File]::WriteAllBytes($Path, $ms.ToArray())
    $w.Close()
}

function Get-PolString([byte[]]$Data) { return [Text.Encoding]::Unicode.GetString($Data).TrimEnd([char]0) }

function Convert-PolValue($e) {
    switch ($e.Type) {
        1  { return @{ Kind = [Microsoft.Win32.RegistryValueKind]::String;       Value = (Get-PolString $e.Data) } }
        2  { return @{ Kind = [Microsoft.Win32.RegistryValueKind]::ExpandString; Value = (Get-PolString $e.Data) } }
        4  { $v = 0; if ($e.Data.Length -ge 4) { $v = [BitConverter]::ToInt32($e.Data, 0) }
             return @{ Kind = [Microsoft.Win32.RegistryValueKind]::DWord; Value = $v } }
        7  { $parts = @((Get-PolString $e.Data).Split([char]0) | Where-Object { $_ -ne '' })
             return @{ Kind = [Microsoft.Win32.RegistryValueKind]::MultiString; Value = [string[]]$parts } }
        11 { $v = [long]0; if ($e.Data.Length -ge 8) { $v = [BitConverter]::ToInt64($e.Data, 0) }
             return @{ Kind = [Microsoft.Win32.RegistryValueKind]::QWord; Value = $v } }
        default { return @{ Kind = [Microsoft.Win32.RegistryValueKind]::Binary; Value = [byte[]]$e.Data } }
    }
}

function Format-PolEntry($e) {
    $friendly = $Script:FriendlyNames[$e.Name]
    $val = ''
    if (-not $e.Name.StartsWith('**')) {
        $v = Convert-PolValue $e
        if ($v.Value -is [array]) { $val = ($v.Value -join ', ') } else { $val = [string]$v.Value }
    }
    if ($friendly) { return "$friendly   ($($e.Name) = $val)" }
    return "$($e.Key)\$($e.Name) = $val"
}

# Scrive le regole di un Registry.pol dentro l'hive (profilo) di un utente
function Set-PolEntriesInHive([Microsoft.Win32.RegistryKey]$HiveRoot, $Entries) {
    foreach ($e in $Entries) {
        $k = $null
        try { $k = $HiveRoot.CreateSubKey($e.Key) } catch { Write-Log "   ! chiave rifiutata da Windows: $($e.Key) - $($_.Exception.GetBaseException().Message)" }
        if (-not $k) { continue }
        try {
            $n = $e.Name
            if ($n.StartsWith('**del.', 'OrdinalIgnoreCase')) {
                $k.DeleteValue($n.Substring(6), $false)
            } elseif ($n -ieq '**delvals.') {
                foreach ($vn in $k.GetValueNames()) { $k.DeleteValue($vn, $false) }
            } elseif ($n.StartsWith('**DeleteValues', 'OrdinalIgnoreCase')) {
                foreach ($vn in (Get-PolString $e.Data).Split(';')) { if ($vn) { $k.DeleteValue($vn, $false) } }
            } elseif ($n.StartsWith('**DeleteKeys', 'OrdinalIgnoreCase')) {
                foreach ($kn in (Get-PolString $e.Data).Split(';')) { if ($kn) { $k.DeleteSubKeyTree($kn, $false) } }
            } elseif ($n.StartsWith('**soft.', 'OrdinalIgnoreCase')) {
                $real = $n.Substring(7)
                if ($null -eq $k.GetValue($real)) { $v = Convert-PolValue $e; $k.SetValue($real, $v.Value, $v.Kind) }
            } elseif ($n.StartsWith('**')) {
                # altre istruzioni speciali (es. **SecureKey): ignorate
            } else {
                $v = Convert-PolValue $e
                $k.SetValue($n, $v.Value, $v.Kind)
            }
        } catch {
            Write-Log "   ! regola rifiutata da Windows: $($e.Key)\$($e.Name) - $($_.Exception.GetBaseException().Message)"
        } finally { $k.Close() }
    }
}

# Rilegge il profilo e restituisce le regole che NON risultano scritte
function Get-MissingEntries([Microsoft.Win32.RegistryKey]$HiveRoot, $Entries) {
    $missing = @()
    foreach ($e in $Entries) {
        if ($e.Name.StartsWith('**')) { continue }
        $want = Convert-PolValue $e
        $have = $null
        try {
            $k = $HiveRoot.OpenSubKey($e.Key)
            if ($k) { try { $have = $k.GetValue($e.Name, $null, 'DoNotExpandEnvironmentNames') } finally { $k.Close() } }
        } catch {}
        if ($null -eq $have -or (@($have) -join '|') -ne (@($want.Value) -join '|')) { $missing += $e }
    }
    return $missing
}

$Script:Problems = @()
function Add-Problem([string]$Text) {
    $Script:Problems += $Text
    Write-Log "   ! $Text"
}

# Messaggio finale: dice "completato" solo se è andato tutto bene
function Complete-Operation([string]$Name) {
    if ($Script:Problems.Count -eq 0) { Write-Log "$Name completato: nessun errore."; return }
    Write-Log "$Name TERMINATO CON PROBLEMI ($($Script:Problems.Count)): guarda le righe con il punto esclamativo."
    Open-Section 'Dettagli'
    Show-Msg "$Name non è riuscito del tutto:`r`n`r`n - $($Script:Problems -join "`r`n - ")`r`n`r`nNel riquadro Dettagli puoi copiare il testo e mandarlo a chi segue il laboratorio." 'OK' 'Warning' | Out-Null
}

function Remove-PolEntriesFromHive([Microsoft.Win32.RegistryKey]$HiveRoot, $Entries) {
    foreach ($e in $Entries) {
        if ($e.Name.StartsWith('**')) { continue }
        $k = $HiveRoot.OpenSubKey($e.Key, $true)
        if ($k) { try { $k.DeleteValue($e.Name, $false) } finally { $k.Close() } }
    }
}

# Aggiorna il numero di versione in gpt.ini (così Windows rilegge le regole utente)
function Update-GptIni([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        $txt = "[General]`r`ngPCFunctionalityVersion=2`r`ngPCUserExtensionNames=$($Script:RegCseExt)`r`nVersion=65536`r`n"
        [IO.File]::WriteAllText($Path, $txt, [Text.Encoding]::ASCII)
        return
    }
    $lines = @(Get-Content -LiteralPath $Path)
    $found = $false; $hasExt = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*Version\s*=\s*(\d+)') {
            $lines[$i] = 'Version=' + ([long]$Matches[1] + 65536); $found = $true
        }
        if ($lines[$i] -match '^\s*gPCUserExtensionNames\s*=') {
            $hasExt = $true
            if ($lines[$i] -notmatch '35378EAC') { $lines[$i] = $lines[$i].TrimEnd() + $Script:RegCseExt }
        }
    }
    if (-not $hasExt) { $lines += "gPCUserExtensionNames=$($Script:RegCseExt)" }
    if (-not $found)  { $lines += 'Version=65536' }
    [IO.File]::WriteAllLines($Path, [string[]]$lines, [Text.Encoding]::ASCII)
}

# =====================================================================
#  ACCOUNT DEL PC
# =====================================================================
function Get-LabUsers {
    $adminSid = 'S-1-5-32-544'
    $adminMembers = @()
    try {
        $adminMembers = @(Get-LocalGroupMember -SID $adminSid -ErrorAction Stop | ForEach-Object { $_.SID.Value })
    } catch {
        try {
            $gName = (New-Object Security.Principal.SecurityIdentifier $adminSid).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
            $g = [ADSI]("WinNT://./$gName,group")
            foreach ($m in $g.psbase.Invoke('Members')) {
                $sidBytes = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
                $adminMembers += (New-Object Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
            }
        } catch { Write-Log "! Impossibile leggere il gruppo Administrators: $_" }
    }
    $list = foreach ($u in (Get-LocalUser)) {
        $sid = $u.SID.Value
        $rid = $sid.Split('-')[-1]
        if ($rid -in @('503','504')) { continue }   # account di sistema (DefaultAccount, WDAGUtility)
        $prof = $null
        try { $prof = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction Stop).ProfileImagePath } catch {}
        if ($prof) { $prof = [Environment]::ExpandEnvironmentVariables($prof) }
        [pscustomobject]@{
            Name        = $u.Name
            Display     = $(if ($u.FullName -and $u.FullName -ne $u.Name) { "$($u.FullName) ($($u.Name))" } else { $u.Name })
            Sid         = $sid
            Enabled     = [bool]$u.Enabled
            IsAdmin     = ($adminMembers -contains $sid)
            ProfilePath = $prof
        }
    }
    return @($list)
}

function Get-Students { return @(Get-LabUsers | Where-Object { $_.Enabled -and -not $_.IsAdmin }) }
function Get-Admins   { return @(Get-LabUsers | Where-Object { $_.IsAdmin }) }

# Apre il profilo (registro) di un utente anche se non è collegato, esegue $Action e lo richiude
function Invoke-WithUserHive($User, [scriptblock]$Action) {
    $hiveName = $User.Sid
    $loaded = $false
    if (-not (Test-Path "Registry::HKEY_USERS\$($User.Sid)")) {
        $ntuser = $null
        if ($User.ProfilePath) { $ntuser = Join-Path $User.ProfilePath 'NTUSER.DAT' }
        if (-not $ntuser -or -not (Test-Path -LiteralPath $ntuser)) {
            Write-Log "   - $($User.Display): profilo non ancora creato (le regole varranno al primo accesso)"
            return $null
        }
        $hiveName = "GL_$($User.Sid)"
        $out = & reg.exe load "HKU\$hiveName" "$ntuser" 2>&1
        if ($LASTEXITCODE -ne 0) {
            Add-Problem "$($User.Display): impossibile aprire il profilo ($out)"
            return $null
        }
        $loaded = $true
        Write-Log "   - $($User.Display): non collegato, profilo aperto da file"
    } else {
        Write-Log "   - $($User.Display): collegato (o profilo ancora caricato da Windows)"
    }
    $root = $null
    try {
        $root = [Microsoft.Win32.Registry]::Users.OpenSubKey($hiveName, $true)
        if (-not $root) { throw "impossibile aprire il registro del profilo ($hiveName)" }
        return (& $Action $root)
    } catch {
        Add-Problem "$($User.Display): errore - $($_.Exception.GetBaseException().Message)"
    } finally {
        if ($root) { $root.Close() }
        if ($loaded) {
            $ok = $false
            for ($i = 0; $i -lt 5; $i++) {
                [GC]::Collect(); [GC]::WaitForPendingFinalizers()
                $out = & reg.exe unload "HKU\$hiveName" 2>&1
                if ($LASTEXITCODE -eq 0) { $ok = $true; break }
                Start-Sleep -Milliseconds 500
            }
            if ($ok) { Write-Log "   - $($User.Display): profilo richiuso correttamente" }
            else { Add-Problem "$($User.Display): PROFILO NON RICHIUSO ($out) - riavvia il PC prima che lo studente acceda" }
        }
    }
}

# Svuota una chiave: toglie tutti i valori e le sottochiavi che si possono togliere.
# Se Windows rifiuta una cancellazione lo annota e va avanti (non blocca il resto).
# Restituisce l'elenco di ciò che è rimasto.
function Clear-KeyTree([Microsoft.Win32.RegistryKey]$Root, [string]$Path) {
    $left = @()
    $k = $null
    try { $k = $Root.OpenSubKey($Path, $true) }
    catch { return @("$Path (apertura: $($_.Exception.GetBaseException().Message))") }
    if (-not $k) { return @() }
    try {
        foreach ($vn in $k.GetValueNames()) {
            try { $k.DeleteValue($vn, $false) } catch { $left += "$Path\$vn (valore: $($_.Exception.GetBaseException().Message))" }
        }
        foreach ($sub in $k.GetSubKeyNames()) {
            if ($sub -ieq 'SystemCertificates') { continue }      # certificati di Windows: non sono blocchi
            $left += @(Clear-KeyTree $Root "$Path\$sub")
            # una chiave vuota rimasta è innocua: se Windows non la lascia togliere, pazienza
            try { $k.DeleteSubKey($sub, $false) } catch {}
        }
    } finally { $k.Close() }
    return $left
}

function Remove-PolicyKeys([Microsoft.Win32.RegistryKey]$Root) {
    foreach ($p in @('Software\Microsoft\Windows\CurrentVersion\Policies', 'Software\Policies')) {
        foreach ($x in @(Clear-KeyTree $Root $p)) { Write-Log "     (non rimosso: $x)" }
    }
}

# Fa dimenticare a Windows quali regole aveva già applicato (così le rilegge)
function Clear-GPHistory([Microsoft.Win32.RegistryKey]$Root) {
    $null = Clear-KeyTree $Root 'Software\Microsoft\Windows\CurrentVersion\Group Policy'
}

# Rende le chiavi delle regole di sola lettura per lo studente (non può cancellarle da PowerShell)
function Protect-PolicyKeys([Microsoft.Win32.RegistryKey]$Root, [string]$UserSid) {
    foreach ($path in @('Software\Policies', 'Software\Microsoft\Windows\CurrentVersion\Policies')) {
        $tmp = $Root.CreateSubKey($path); if ($tmp) { $tmp.Close() }
        $k = $Root.OpenSubKey($path, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                              [Security.AccessControl.RegistryRights]'ReadKey, ChangePermissions')
        if (-not $k) { continue }
        try {
            $sec = New-Object Security.AccessControl.RegistrySecurity
            $sec.SetAccessRuleProtection($true, $false)
            $inh  = [Security.AccessControl.InheritanceFlags]::ContainerInherit
            $prop = [Security.AccessControl.PropagationFlags]::None
            $rules = @(
                @('S-1-5-18',     'FullControl'),   # SYSTEM
                @('S-1-5-32-544', 'FullControl'),   # Administrators
                @($UserSid,       'ReadKey'),       # lo studente: solo lettura
                @('S-1-5-12',     'ReadKey'),       # RESTRICTED
                @('S-1-15-2-1',   'ReadKey')        # ALL APPLICATION PACKAGES (app come Impostazioni)
            )
            foreach ($r in $rules) {
                $sid = New-Object Security.Principal.SecurityIdentifier $r[0]
                $sec.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule($sid, [Security.AccessControl.RegistryRights]$r[1], $inh, $prop, 'Allow')))
            }
            $k.SetAccessControl($sec)
        } finally { $k.Close() }
    }
}

function Get-DesktopPath([Microsoft.Win32.RegistryKey]$Root, $User) {
    $path = $null
    $k = $Root.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders')
    if ($k) {
        try { $path = $k.GetValue('Desktop', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $k.Close() }
    }
    if (-not $path) { $path = '%USERPROFILE%\Desktop' }
    if ($User.ProfilePath) { $path = $path -ireplace '%USERPROFILE%', $User.ProfilePath.Replace('$', '$$') }
    return [Environment]::ExpandEnvironmentVariables($path)
}

# =====================================================================
#  DESKTOP IN SOLA LETTURA (permessi NTFS)
# =====================================================================
function Set-DesktopLock($User, [string]$DesktopPath, [bool]$Lock) {
    if (-not $DesktopPath -or -not (Test-Path -LiteralPath $DesktopPath)) {
        Write-Log "   - $($User.Display): cartella Desktop non trovata"
        return
    }
    try {
        $di  = Get-Item -LiteralPath $DesktopPath -Force
        $acl = $di.GetAccessControl('Access')
        $sid = New-Object Security.Principal.SecurityIdentifier $User.Sid
        $ownerRights = New-Object Security.Principal.SecurityIdentifier 'S-1-3-4'
        # Togli eventuali blocchi precedenti
        foreach ($r in @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))) {
            if (($r.IdentityReference -eq $sid -and $r.AccessControlType -eq 'Deny') -or $r.IdentityReference -eq $ownerRights) {
                $null = $acl.RemoveAccessRuleSpecific($r)
            }
        }
        if ($Lock) {
            $FSR = [Security.AccessControl.FileSystemRights]
            $none = [Security.AccessControl.InheritanceFlags]::None
            $both = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
            # cartella Desktop: niente nuovi file/cartelle, niente cancellazioni, niente modifica permessi
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,
                ($FSR::CreateFiles -bor $FSR::CreateDirectories -bor $FSR::DeleteSubdirectoriesAndFiles -bor $FSR::ChangePermissions -bor $FSR::TakeOwnership),
                $none, 'None', 'Deny')))
            # contenuto del Desktop: non si cancella e non si modifica
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,
                ($FSR::Delete -bor $FSR::WriteData -bor $FSR::AppendData -bor $FSR::DeleteSubdirectoriesAndFiles -bor $FSR::ChangePermissions),
                $both, 'InheritOnly', 'Deny')))
            # il proprietario (lo studente) non può riprendersi i permessi
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($ownerRights,
                $FSR::ReadAndExecute, $none, 'None', 'Allow')))
        }
        $di.SetAccessControl($acl)
        if ($Lock) { Write-Log "   - $($User.Display): Desktop in sola lettura" } else { Write-Log "   - $($User.Display): Desktop sbloccato" }
    } catch {
        Write-Log "   ! $($User.Display): impossibile modificare i permessi del Desktop - $($_.Exception.Message)"
    }
}

# =====================================================================
#  BLOCCO PROGRAMMI (Criteri restrizione software) + Microsoft Store
# =====================================================================
function Get-ExpandedException([string]$Exc, [string]$ProfilePath) {
    $p = $Exc
    if ($ProfilePath) {
        $p = $p -ireplace '%USERPROFILE%', $ProfilePath.Replace('$', '$$')
        $p = $p -ireplace '%LOCALAPPDATA%', (Join-Path $ProfilePath 'AppData\Local').Replace('$', '$$')
        $p = $p -ireplace '%APPDATA%', (Join-Path $ProfilePath 'AppData\Roaming').Replace('$', '$$')
    }
    return [Environment]::ExpandEnvironmentVariables($p).TrimEnd('\')
}

function Get-AllowedRoots([string[]]$Exceptions, $Students, $Admins) {
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)})) { if ($r) { $roots.Add($r.TrimEnd('\')) } }
    foreach ($a in $Admins) { if ($a.ProfilePath) { $roots.Add($a.ProfilePath.TrimEnd('\')) } }
    foreach ($e in $Exceptions) {
        if ($e -match '%USERPROFILE%|%LOCALAPPDATA%|%APPDATA%') {
            $roots.Add($e.TrimEnd('\'))                                   # regola generica (con variabile)
            foreach ($s in $Students) { if ($s.ProfilePath) { $roots.Add((Get-ExpandedException $e $s.ProfilePath)) } }
        } else {
            $roots.Add((Get-ExpandedException $e $null))
        }
    }
    return @($roots | Select-Object -Unique)
}

function Get-LauncherRules {
    # es. E:\BloccAvo  ->  ?:\BloccAvo\AVVIA_BloccAvo.cmd  (e *:\... per sicurezza)
    if ($Script:Root -notmatch '^[A-Za-z]:\\') { return @() }
    $rel = $Script:Root.Substring(2).TrimEnd('\') + '\AVVIA_BloccAvo.cmd'
    # percorso esatto attuale + qualunque lettera della chiavetta
    return @(($Script:Root.TrimEnd('\') + '\AVVIA_BloccAvo.cmd'), "?:$rel", "*:$rel")
}

function Remove-SoftwareRestriction {
    # Copia di sicurezza di eventuali criteri preesistenti non creati da questo programma
    if (Test-Path $Script:SaferKey) {
        $mark = (Get-ItemProperty $Script:SaferKey -ErrorAction SilentlyContinue).GestioneLab
        if (-not $mark) {
            $bk = Join-Path $Script:DataDir ("Backup\Safer_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.reg')
            New-Item -ItemType Directory -Force -Path (Split-Path $bk) | Out-Null
            $null = & reg.exe export 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Safer' "$bk" /y 2>&1
            Write-Log "   - Trovati criteri di restrizione preesistenti: copia salvata in $bk"
        }
        Remove-Item $Script:SaferKey -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Add-SaferPath([string]$LevelKey, [string]$Path) {
    $k = Join-Path $LevelKey ('{' + [guid]::NewGuid().ToString() + '}')
    New-Item -Path $k -Force | Out-Null
    New-ItemProperty $k -Name 'ItemData'    -PropertyType ExpandString -Value $Path -Force | Out-Null
    New-ItemProperty $k -Name 'SaferFlags'  -PropertyType DWord -Value 0 -Force | Out-Null
    New-ItemProperty $k -Name 'Description' -PropertyType String -Value 'GestioneLab' -Force | Out-Null
}

# BlockApps   = solo Windows, Programmi ed eccezioni
# BlockPS     = PowerShell bloccato (regola più specifica di C:\Windows, quindi vince)
# Cartelle dentro Windows e Programmi dove gli studenti possono creare file: chi ci copia un
# programma potrebbe avviarlo, perché Windows e Programmi sono consentiti. Vanno vietate.
$Script:WritableSystemFolders = @('Tasks', 'Temp', 'tracing', 'Registration\CRMLog', 'debug\WIA',
    'PLA\Reports', 'PLA\Rules', 'PLA\Templates', 'System32\Tasks', 'System32\Tasks_Migrated', 'System32\FxsTmp',
    'System32\com\dmp', 'System32\Microsoft\Crypto\RSA\MachineKeys', 'System32\spool\PRINTERS',
    'System32\spool\SERVERS', 'System32\spool\drivers\color', 'System32\LogFiles\WMI', 'SysWOW64\Tasks',
    'SysWOW64\FxsTmp', 'SysWOW64\com\dmp', 'SysWOW64\Microsoft\Crypto\RSA\MachineKeys')

function Find-WritableFolders([string[]]$Roots, [string[]]$ExtraSids, [int]$MaxDepth) {
    # Everyone, Authenticated Users, Users, Interactive, Guests + gli account studenti
    $sids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', 'S-1-5-32-546') + @($ExtraSids | Where-Object { $_ })
    $FSR = [Security.AccessControl.FileSystemRights]
    $write = [int]($FSR::WriteData -bor $FSR::AppendData)   # creare file o sottocartelle
    $found = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Generic.Stack[object]
    foreach ($r in $Roots) { if ($r -and (Test-Path -LiteralPath $r)) { $stack.Push(@(0, $r)) } }
    while ($stack.Count -gt 0) {
        $it = $stack.Pop(); $lv = $it[0]; $d = $it[1]
        $di = New-Object IO.DirectoryInfo $d
        if ($di.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }   # collegamenti: non si seguono
        $hit = $false
        try {
            foreach ($a in $di.GetAccessControl('Access').GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                if ($a.AccessControlType -ne 'Allow') { continue }
                if ($a.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
                if ($sids -notcontains $a.IdentityReference.Value) { continue }
                if (([int]$a.FileSystemRights -band $write) -ne 0) { $hit = $true; break }
            }
        } catch {}
        if ($hit) { $found.Add($d); continue }   # il divieto vale anche per le sottocartelle
        if ($lv -ge $MaxDepth) { continue }
        try { foreach ($s in [IO.Directory]::GetDirectories($d)) { $stack.Push(@(($lv + 1), $s)) } } catch {}
    }
    return $found
}

# Cartelle da vietare: elenco fisso di Windows + ricerca in Windows e Programmi (qualche secondo).
# Se una cartella è tra i programmi consentiti del laboratorio, non viene vietata.
function Get-DeniedFolders([string[]]$Exceptions, $Students) {
    if ($Script:DeniedCache -and $Script:DeniedCache.Time -gt (Get-Date).AddMinutes(-10)) { $list = $Script:DeniedCache.List }
    else {
        $sids = @($Students | ForEach-Object { $_.Sid })
        $list = @($Script:WritableSystemFolders | ForEach-Object { Join-Path $env:SystemRoot $_ } | Where-Object { Test-Path -LiteralPath $_ })
        $list += @(Find-WritableFolders @($env:SystemRoot) $sids 2)
        $list += @(Find-WritableFolders @($env:ProgramFiles, ${env:ProgramFiles(x86)}) $sids 3)
        $list = @($list | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)
        $Script:DeniedCache = @{ Time = (Get-Date); List = $list }
    }
    $exc = @($Exceptions | Where-Object { $_ -notmatch '%' } | ForEach-Object { Get-ExpandedException $_ $null })
    return @($list | Where-Object {
        $d = $_
        -not @($exc | Where-Object { $d -ieq $_ -or $d.StartsWith($_.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) })
    })
}

# Come decide Windows: vince la regola più precisa (il percorso più lungo); a parità vince il divieto
function Test-PathBlocked([string]$Path, [string[]]$Allowed, [string[]]$Denied) {
    $best = -1; $blocked = $true
    foreach ($a in $Allowed) {
        $a = $a.TrimEnd('\')
        if (($Path -ieq $a -or $Path.StartsWith($a + '\', [StringComparison]::OrdinalIgnoreCase)) -and $a.Length -gt $best) { $best = $a.Length; $blocked = $false }
    }
    foreach ($d in $Denied) {
        $d = $d.TrimEnd('\')
        if (($Path -ieq $d -or $Path.StartsWith($d + '\', [StringComparison]::OrdinalIgnoreCase)) -and $d.Length -ge $best) { $best = $d.Length; $blocked = $true }
    }
    return $blocked
}

function Set-SoftwareRestriction([string[]]$Exceptions, $Students, $Admins, [bool]$BlockApps, [bool]$BlockPS) {
    Remove-SoftwareRestriction
    if (-not $BlockApps -and -not $BlockPS) { return }
    New-Item -Path $Script:SaferKey -Force | Out-Null
    $level = 262144; if ($BlockApps) { $level = 0 }
    New-ItemProperty $Script:SaferKey -Name 'DefaultLevel'        -PropertyType DWord -Value $level -Force | Out-Null
    New-ItemProperty $Script:SaferKey -Name 'TransparentEnabled'  -PropertyType DWord -Value 1 -Force | Out-Null
    New-ItemProperty $Script:SaferKey -Name 'PolicyScope'         -PropertyType DWord -Value 1 -Force | Out-Null   # tutti tranne gli amministratori
    New-ItemProperty $Script:SaferKey -Name 'AuthenticodeEnabled' -PropertyType DWord -Value 0 -Force | Out-Null
    New-ItemProperty $Script:SaferKey -Name 'ExecutableTypes'     -PropertyType MultiString -Value $Script:ExeTypes -Force | Out-Null
    New-ItemProperty $Script:SaferKey -Name 'GestioneLab'         -PropertyType DWord -Value 1 -Force | Out-Null

    if ($BlockApps) {
        $allow = Join-Path $Script:SaferKey '262144\Paths'
        New-Item -Path $allow -Force | Out-Null
        foreach ($r in (Get-AllowedRoots $Exceptions $Students $Admins)) { Add-SaferPath $allow $r }
        # Consente SOLO il file di avvio di questo programma sulla chiavetta (qualunque lettera prenda)
        foreach ($r in (Get-LauncherRules)) { Add-SaferPath $allow $r }
        # Vieta le cartelle di Windows e Programmi dove gli studenti possono scrivere
        $denied = @(Get-DeniedFolders $Exceptions $Students)
        if ($denied.Count -gt 0) {
            $deny = Join-Path $Script:SaferKey '0\Paths'
            New-Item -Path $deny -Force | Out-Null
            foreach ($r in $denied) { Add-SaferPath $deny $r }
            Write-Log "   - Cartelle vietate perché gli studenti ci possono scrivere: $($denied.Count)"
            foreach ($r in $denied) { Write-Log "       $r" }
        }
    }
    if ($BlockPS) {
        $deny = Join-Path $Script:SaferKey '0\Paths'
        New-Item -Path $deny -Force | Out-Null
        foreach ($r in @("$env:SystemRoot\System32\WindowsPowerShell", "$env:SystemRoot\SysWOW64\WindowsPowerShell",
                         "$env:ProgramFiles\PowerShell")) { Add-SaferPath $deny $r }
    }
}

function Get-SoftwareRestrictionLevel {
    try { return (Get-ItemProperty $Script:SaferKey -ErrorAction Stop).DefaultLevel } catch { return $null }
}

# Windows Pro ignora i criteri che chiudono il Microsoft Store: qui gli si toglie Internet
# (regole del firewall), ma SOLO quando lo usa uno studente. Il Tecnico resta libero.
function Set-StoreFirewall([bool]$Block, $Students) {
    try {
        Get-NetFirewallRule -Name 'GestioneLab_Store_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop
        $left = @(Get-NetFirewallRule -Name 'GestioneLab_Store_*' -ErrorAction SilentlyContinue)
        if ($left.Count -gt 0) { throw "$($left.Count) vecchie regole non rimosse" }
        if (-not $Block) { return }
        if ((Get-Service MpsSvc).Status -ne 'Running' -or @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -ne 'True' }).Count -gt 0) {
            Add-Problem 'Microsoft Store: il firewall di Windows è spento (o sostituito da un antivirus), lo Store potrebbe non essere bloccato'
        }
        $exes = @(Get-AppxPackage -AllUsers -Name 'Microsoft.WindowsStore' -ErrorAction SilentlyContinue |
            Where-Object { $_.InstallLocation } | ForEach-Object { $_.InstallLocation } | Sort-Object -Unique | ForEach-Object {
                foreach ($n in @('WinStore.App.exe', 'StoreDesktopExtension.exe', 'store.exe')) {
                    $x = Join-Path $_ $n; if (Test-Path -LiteralPath $x) { $x }
                } })
        $count = 0; $n = 0
        foreach ($st in @($Students)) {
            if (-not $st) { continue }
            $n++
            # 1) la app Store nel suo contenitore  2) i suoi programmi di supporto
            $null = New-NetFirewallRule -Name "GestioneLab_Store_$($st.Sid)" -DisplayName "GestioneLab - Store bloccato ($($st.Name))" -Direction Outbound -Action Block -Profile Any -Package $Script:StoreSid -Owner $st.Sid -ErrorAction Stop
            $count++
            $i = 0
            foreach ($x in $exes) {
                $i++
                $null = New-NetFirewallRule -Name "GestioneLab_Store_$($st.Sid)_$i" -DisplayName "GestioneLab - Store bloccato ($($st.Name)) $i" -Direction Outbound -Action Block -Profile Any -Program $x -LocalUser "D:(A;;CC;;;$($st.Sid))" -ErrorAction Stop
                $count++
            }
        }
        Write-Log "   - Microsoft Store senza Internet per $n account studente ($count regole firewall)"
    } catch {
        Add-Problem "Microsoft Store: regola del firewall non riuscita - $($_.Exception.GetBaseException().Message)"
    }
}

function Set-StoreBlock([bool]$Block, $Students) {
    Set-StoreFirewall $Block $Students
    if (-not (Test-Path $Script:AppxKey)) { New-Item -Path $Script:AppxKey -Force | Out-Null }
    $v = 0; if ($Block) { $v = 1 }
    New-ItemProperty $Script:AppxKey -Name 'BlockNonAdminUserInstall' -PropertyType DWord -Value $v -Force | Out-Null
}

# =====================================================================
#  ECCEZIONI E RICERCA DEI PROGRAMMI CHE VERREBBERO BLOCCATI
# =====================================================================
function Read-Exceptions([string]$LabDir) {
    $f = Join-Path $LabDir 'eccezioni.txt'
    if (-not (Test-Path -LiteralPath $f)) { return @() }
    return @(Get-Content -LiteralPath $f -Encoding UTF8 | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
}

# Siti vietati in Chrome ed Edge (file siti_bloccati.txt del laboratorio)
$Script:DefaultSites = @('poki.com', 'poki.it', 'crazygames.com', 'crazygames.it', 'coolmathgames.com', 'roblox.com',
    'now.gg', 'nowgg.me', 'friv.com', 'y8.com', 'miniclip.com', 'kizi.com', 'agame.com', 'kongregate.com', 'armorgames.com',
    'addictinggames.com', 'silvergames.com', 'gamesgames.com', 'itch.io', 'gamejolt.com', 'krunker.io', 'slither.io',
    'agar.io', 'shellshock.io', 'smashkarts.io', 'bloxd.io', '1v1.lol', 'lagged.com', 'gamepix.com', 'twitch.tv')

function Get-SitesFile([string]$LabDir) {
    $f = Join-Path $LabDir 'siti_bloccati.txt'
    if (-not (Test-Path -LiteralPath $f)) {
        $lines = @('# Siti bloccati agli studenti in Chrome ed Edge (spunta "Siti di giochi ed estensioni").',
                   '# Un sito per riga, senza http:// (esempio: poki.com). Blocca anche i sottodomini.',
                   '# Le righe che iniziano con # vengono ignorate. Le modifiche valgono sui PC dopo APPLICA.', '') + $Script:DefaultSites
        try { Set-Content -LiteralPath $f -Value $lines -Encoding UTF8 -ErrorAction Stop } catch {}
    }
    return $f
}

function Read-Sites([string]$LabDir) {
    $f = Join-Path $LabDir 'siti_bloccati.txt'
    $raw = $(if (Test-Path -LiteralPath $f) { Get-Content -LiteralPath $f -Encoding UTF8 } else { $Script:DefaultSites })
    return @($raw | ForEach-Object { ($_.Trim().ToLower() -replace '^[a-z]+://', '' -replace '^www\.', '').TrimEnd('/') } |
             Where-Object { $_ -and -not $_.StartsWith('#') } | Select-Object -Unique)
}

function Add-Exceptions([string]$LabDir, [string[]]$Paths) {
    $f = Join-Path $LabDir 'eccezioni.txt'
    $existing = Read-Exceptions $LabDir
    $new = @($Paths | Where-Object { $_ -and ($existing -notcontains $_) } | Select-Object -Unique)
    if (-not $new) { return }
    $lines = @()
    if (-not (Test-Path -LiteralPath $f)) {
        $lines += '# Eccezioni al blocco dei programmi per questo laboratorio.'
        $lines += '# Una cartella (o un file) per riga. %USERPROFILE% = cartella personale di ogni studente.'
        $lines += ''
    }
    $lines += "# aggiunte il $(Get-Date -Format 'dd/MM/yyyy') sul PC $env:COMPUTERNAME"
    $lines += $new
    Add-Content -LiteralPath $f -Value $lines -Encoding UTF8
}

function Get-SuggestedException([string]$Target, [string]$ProfilePath) {
    if ($ProfilePath -and $Target.StartsWith($ProfilePath + '\', [StringComparison]::OrdinalIgnoreCase)) {
        $parts = $Target.Substring($ProfilePath.Length + 1).Split('\')
        if ($parts[0] -ieq 'AppData' -and $parts.Count -ge 4) {
            $n = 3
            if ($parts[2] -ieq 'Programs' -and $parts.Count -ge 5) { $n = 4 }
            return '%USERPROFILE%\' + ($parts[0..($n - 1)] -join '\')
        }
        return '%USERPROFILE%\' + $parts[0]
    }
    return (Split-Path $Target -Parent)
}

function Get-CommandExe([string]$Cmd) {
    $Cmd = $Cmd.Trim()
    if (-not $Cmd) { return $null }
    if ($Cmd.StartsWith('"')) { $end = $Cmd.IndexOf('"', 1); if ($end -gt 1) { return $Cmd.Substring(1, $end - 1) } }
    $m = [regex]::Match($Cmd, '^(.+?\.(exe|com|bat|cmd|vbs|js))\b', 'IgnoreCase')
    if ($m.Success) { return $m.Groups[1].Value }
    return $Cmd.Split(' ')[0]
}

function Find-BlockedPrograms($Students, $Admins, [string[]]$Exceptions) {
    $found = @{}
    $roots = @(@($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ })
    $adminProfiles = @($Admins | Where-Object { $_.ProfilePath } | ForEach-Object { $_.ProfilePath })
    $sh = New-Object -ComObject WScript.Shell
    $denied = @(Get-DeniedFolders $Exceptions $Students)

    $check = {
        param([string]$Target, [string]$Label, $Student)
        if (-not $Target) { return }
        $prof = $null; if ($Student) { $prof = $Student.ProfilePath }
        $t = Get-ExpandedException $Target $prof
        if (-not [IO.Path]::IsPathRooted($t)) { return }   # es. "rundll32.exe": si trova in Windows
        $ext = [IO.Path]::GetExtension($t).TrimStart('.').ToUpper()
        if ($Script:ExeTypes -notcontains $ext) { return }
        $allowed = @($roots + $adminProfiles)
        foreach ($e in $Exceptions) {
            if ($Student) { $allowed += (Get-ExpandedException $e $Student.ProfilePath) }
            else { foreach ($s in $Students) { if ($s.ProfilePath) { $allowed += (Get-ExpandedException $e $s.ProfilePath) } } }
        }
        if (-not (Test-PathBlocked $t $allowed $denied)) { return }
        $keyT = $t.ToLower()
        $who = 'tutti'; if ($Student) { $who = $Student.Display }
        if ($found.ContainsKey($keyT)) {
            if ($found[$keyT].Utente -notmatch [regex]::Escape($who)) { $found[$keyT].Utente += ", $who" }
            return
        }
        $found[$keyT] = [pscustomobject]@{
            Nome      = $Label
            Programma = $t
            Utente    = $who
            Proposta  = (Get-SuggestedException $t $prof)
        }
    }

    $scanLinks = {
        param([string[]]$Folders, $Student)
        foreach ($f in $Folders) {
            if (-not $f -or -not (Test-Path -LiteralPath $f)) { continue }
            foreach ($lnk in (Get-ChildItem -LiteralPath $f -Recurse -Filter *.lnk -Force -ErrorAction SilentlyContinue)) {
                try { $tgt = $sh.CreateShortcut($lnk.FullName).TargetPath } catch { continue }
                & $check $tgt $lnk.BaseName $Student
            }
        }
    }

    foreach ($s in $Students) {
        if (-not $s.ProfilePath) { continue }
        $desktop = Join-Path $s.ProfilePath 'Desktop'
        $runCmds = Invoke-WithUserHive $s {
            param($root)
            $desk = Get-DesktopPath $root $s
            $cmds = @()
            $k = $root.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run')
            if ($k) { try { foreach ($n in $k.GetValueNames()) { $cmds += ,@($n, [string]$k.GetValue($n)) } } finally { $k.Close() } }
            return @{ Desktop = $desk; Run = $cmds }
        }
        if ($runCmds -and $runCmds.Desktop) { $desktop = $runCmds.Desktop }
        & $scanLinks @($desktop,
                       (Join-Path $s.ProfilePath 'AppData\Roaming\Microsoft\Windows\Start Menu'),
                       (Join-Path $s.ProfilePath 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch')) $s
        if ($runCmds -and $runCmds.Run) {
            foreach ($r in $runCmds.Run) { & $check (Get-CommandExe $r[1]) ("Avvio automatico: " + $r[0]) $s }
        }
    }
    # collegamenti comuni a tutti gli utenti
    & $scanLinks @((Join-Path $env:PUBLIC 'Desktop'), (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu')) $null
    foreach ($runKey in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
        $item = Get-Item $runKey -ErrorAction SilentlyContinue
        if ($item) { foreach ($n in $item.GetValueNames()) { & $check (Get-CommandExe ([string]$item.GetValue($n))) ("Avvio automatico: " + $n) $null } }
    }
    return @($found.Values | Sort-Object Nome)
}

# Finestra con l'elenco dei programmi che verranno bloccati e le caselle "Consenti"
function Show-ExceptionsDialog($Found, [string]$LabDir, [string]$LabName, [switch]$BeforeApply) {
    $d = New-Object System.Windows.Forms.Form
    $d.Text = "BloccAvo - Programmi bloccati nel laboratorio $LabName"
    $d.Size = New-Object System.Drawing.Size(920, 520)
    $d.StartPosition = 'CenterParent'
    $d.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
    $d.MinimizeBox = $false

    $lbl = New-Object System.Windows.Forms.Label
    $lbl.SetBounds(12, 10, 880, 60)
    $lbl.Text = "Con il blocco attivo gli studenti non potranno avviare questi programmi.`r`n" +
                "Metti la spunta su 'Consenti' solo per quelli che servono alle lezioni: varranno per tutto il laboratorio '$LabName'."
    $d.Controls.Add($lbl)

    $grid = New-Object System.Windows.Forms.DataGridView
    $grid.SetBounds(12, 75, 880, 340)
    $grid.Anchor = 'Top, Bottom, Left, Right'
    $grid.AllowUserToAddRows = $false
    $grid.AllowUserToDeleteRows = $false
    $grid.RowHeadersVisible = $false
    $grid.SelectionMode = 'FullRowSelect'
    $grid.AutoSizeColumnsMode = 'Fill'
    $grid.BackgroundColor = [System.Drawing.Color]::White
    $c0 = New-Object System.Windows.Forms.DataGridViewCheckBoxColumn; $c0.HeaderText = 'Consenti'; $c0.FillWeight = 12
    $c1 = New-Object System.Windows.Forms.DataGridViewTextBoxColumn;  $c1.HeaderText = 'Programma'; $c1.ReadOnly = $true; $c1.FillWeight = 22
    $c2 = New-Object System.Windows.Forms.DataGridViewTextBoxColumn;  $c2.HeaderText = 'Account'; $c2.ReadOnly = $true; $c2.FillWeight = 14
    $c3 = New-Object System.Windows.Forms.DataGridViewTextBoxColumn;  $c3.HeaderText = 'Si trova in'; $c3.ReadOnly = $true; $c3.FillWeight = 40
    $c4 = New-Object System.Windows.Forms.DataGridViewTextBoxColumn;  $c4.HeaderText = 'Cartella da consentire (si può modificare)'; $c4.FillWeight = 40
    foreach ($col in @($c0, $c1, $c2, $c3, $c4)) { $null = $grid.Columns.Add($col) }
    foreach ($f in $Found) { $null = $grid.Rows.Add($false, $f.Nome, $f.Utente, $f.Programma, $f.Proposta) }
    $d.Controls.Add($grid)

    $exc = Read-Exceptions $LabDir
    $lblExc = New-Object System.Windows.Forms.Label
    $lblExc.SetBounds(12, 420, 880, 22)
    $lblExc.Anchor = 'Bottom, Left, Right'
    $lblExc.Text = 'Già consentiti: ' + $(if ($exc) { $exc -join '   |   ' } else { 'nessuna' })
    $d.Controls.Add($lblExc)

    $btnSave = New-Object System.Windows.Forms.Button
    $btnSave.SetBounds(12, 448, 300, 30); $btnSave.Anchor = 'Bottom, Left'
    $btnSave.Text = $(if ($BeforeApply) { 'Consenti quelli spuntati e continua' } else { 'Consenti quelli spuntati' })
    $btnSave.DialogResult = 'OK'
    $d.Controls.Add($btnSave)

    $btnSkip = New-Object System.Windows.Forms.Button
    $btnSkip.SetBounds(322, 448, 260, 30); $btnSkip.Anchor = 'Bottom, Left'
    $btnSkip.Text = $(if ($BeforeApply) { 'Bloccali tutti e continua' } else { 'Chiudi' })
    $btnSkip.DialogResult = 'Ignore'
    $d.Controls.Add($btnSkip)

    if ($BeforeApply) {
        $btnCancel = New-Object System.Windows.Forms.Button
        $btnCancel.SetBounds(792, 448, 100, 30); $btnCancel.Anchor = 'Bottom, Right'
        $btnCancel.Text = 'Annulla'
        $btnCancel.DialogResult = 'Cancel'
        $d.Controls.Add($btnCancel)
        $d.CancelButton = $btnCancel
    }

    $res = $d.ShowDialog()
    if ($res -eq 'OK') {
        $grid.EndEdit()
        $sel = @()
        foreach ($row in $grid.Rows) { if ($row.Cells[0].Value -eq $true -and $row.Cells[4].Value) { $sel += [string]$row.Cells[4].Value } }
        if ($sel) { Add-Exceptions $LabDir $sel; Write-Log "Programmi consentiti nel laboratorio '$LabName': $($sel -join ', ')" }
        return 'OK'
    }
    if ($res -eq 'Ignore') { return 'Skip' }
    return 'Cancel'
}

# =====================================================================
#  STATO, CONFRONTO, IMPOSTAZIONI
# =====================================================================
function Get-State {
    $s = @{ Laboratorio = $null; Data = $null; Stato = $null; Eccezioni = @(); Categorie = $null }
    if (Test-Path $Script:StateKey) {
        $p = Get-ItemProperty $Script:StateKey
        $s.Laboratorio = $p.Laboratorio; $s.Data = $p.DataApplica; $s.Stato = $p.Stato
        if ($p.Eccezioni) { $s.Eccezioni = @($p.Eccezioni) }
        if ($p.Categorie) { $s.Categorie = ConvertFrom-CatList $p.Categorie }
    }
    return $s
}

function Save-State([hashtable]$Values) {
    # ATTENZIONE: New-Item -Force su una chiave esistente la svuota
    if (-not (Test-Path $Script:StateKey)) { New-Item -Path $Script:StateKey -Force | Out-Null }
    foreach ($k in $Values.Keys) {
        if ($k -eq 'Categorie') {
            New-ItemProperty $Script:StateKey -Name 'Categorie' -PropertyType MultiString -Value (ConvertTo-CatList $Values[$k]) -Force | Out-Null
        } elseif ($k -eq 'Eccezioni') {
            New-ItemProperty $Script:StateKey -Name 'Eccezioni' -PropertyType MultiString -Value ([string[]]@($Values[$k])) -Force | Out-Null
        } else {
            New-ItemProperty $Script:StateKey -Name $k -PropertyType String -Value ([string]$Values[$k]) -Force | Out-Null
        }
    }
}

function Get-FolderFingerprint([string]$Dir) {
    if (-not (Test-Path -LiteralPath $Dir)) { return $null }
    $full = (Get-Item -LiteralPath $Dir -Force).FullName.TrimEnd('\')
    $items = Get-ChildItem -LiteralPath $full -Recurse -File -Force | Sort-Object FullName | ForEach-Object {
        $_.FullName.Substring($full.Length).ToLower() + '=' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    }
    return ($items -join '|')
}

function Get-Labs {
    if (-not (Test-Path -LiteralPath $Script:LabsDir)) { return @() }
    return @(Get-ChildItem -LiteralPath $Script:LabsDir -Directory |
             Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'GroupPolicyUsers') } |
             ForEach-Object { $_.Name })
}

function Get-Setting([string]$Name) {
    if (-not (Test-Path -LiteralPath $Script:IniFile)) { return $null }
    foreach ($l in (Get-Content -LiteralPath $Script:IniFile -Encoding UTF8)) {
        if ($l -match "^\s*$([regex]::Escape($Name))\s*=\s*(.*)$") { return $Matches[1].Trim() }
    }
    return $null
}

function Set-Setting([string]$Name, [string]$Value) {
    $lines = @()
    if (Test-Path -LiteralPath $Script:IniFile) { $lines = @(Get-Content -LiteralPath $Script:IniFile -Encoding UTF8 | Where-Object { $_ -notmatch "^\s*$([regex]::Escape($Name))\s*=" }) }
    $lines += "$Name=$Value"
    try { Set-Content -LiteralPath $Script:IniFile -Value $lines -Encoding UTF8 } catch {}
}

function Get-GlobalUserPolicies {
    $p = Join-Path $Script:GPGlobal 'User\Registry.pol'
    try { $l = Read-PolFile $p; return $l.ToArray() } catch { return @() }
}

function Get-StudentSessions($Students) {
    $names = @($Students | ForEach-Object { $_.Name })
    $sessions = @{}
    foreach ($p in @(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue)) {
        if (-not $p.UserName) { continue }
        $n = $p.UserName.Split('\')[-1]
        $match = @($Students | Where-Object { $_.Name -eq $n }); if ($match) { $sessions[$p.SessionId] = $match[0].Display }
    }
    return $sessions
}

function Invoke-GpUpdate {
    Write-Log 'Aggiornamento di Windows (può richiedere fino a un minuto)...'
    $p = Start-Process cmd.exe -ArgumentList '/c echo N| gpupdate /force' -WindowStyle Hidden -PassThru
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not $p.HasExited -and $sw.Elapsed.TotalSeconds -lt 180) { Wait-UI 200 }
    if (-not $p.HasExited) { Write-Log '   ! Windows non ha finito in tempo, continua da solo in sottofondo' }
}

function Request-Logoff($Students) {
    $sessions = Get-StudentSessions $Students
    if ($sessions.Count -eq 0) {
        Write-Log 'Nessuno studente collegato: le modifiche valgono dal prossimo accesso.'
        Show-Msg "Fatto.`r`n`r`nNessuno studente è collegato: le modifiche valgono dal prossimo accesso." | Out-Null
        return
    }
    $who = (@($sessions.Values) | Select-Object -Unique) -join ', '
    $r = Show-Msg ("Fatto. Le modifiche valgono quando $who esce e rientra.`r`n`r`n" +
                   "Disconnettere adesso?`r`nI lavori non salvati andranno persi.") 'YesNo' 'Question'
    if ($r -ne 'Yes') {
        Write-Log "Ricorda: per vedere le modifiche $who deve uscire e rientrare."
        return
    }
    $mySession = (Get-Process -Id $PID).SessionId
    foreach ($id in @($sessions.Keys | Where-Object { $_ -ne $mySession })) {
        Write-Log "Disconnessione di $($sessions[$id])..."
        & logoff.exe $id
    }
    if ($sessions.ContainsKey($mySession)) {
        Write-Log 'Disconnessione di questa sessione...'
        Wait-UI 800
        & logoff.exe $mySession
    }
}

# =====================================================================
#  OPERAZIONI PRINCIPALI
# =====================================================================
function Copy-RulesToPC([string]$LabDir, [hashtable]$Cats) {
    $src = Join-Path $LabDir 'GroupPolicyUsers'
    foreach ($d in @($Script:GPUOff, $Script:GPU)) {
        if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction Stop }
    }
    Copy-Item -LiteralPath $src -Destination $Script:GPU -Recurse -Force -ErrorAction Stop
    try { (Get-Item -LiteralPath $Script:GPU -Force).Attributes = 'Directory, Hidden' } catch {}
    # Tiene solo le regole delle categorie spuntate e aggiunge quelle di base mancanti
    $pcPol  = Join-Path $Script:GPU "$($Script:NonAdminSid)\User\Registry.pol"
    $labPol = Join-Path $src "$($Script:NonAdminSid)\User\Registry.pol"
    Write-PolFile $pcPol (Build-PolEntries (Read-PolFile $labPol) $Cats (Read-Sites $LabDir))
    Update-GptIni (Join-Path $Script:GPU "$($Script:NonAdminSid)\gpt.ini")
}

function Write-CategoriesLog([hashtable]$Cats) {
    foreach ($c in $Script:Categories) {
        $mark = $(if ($Cats[$c.Id]) { '[X] bloccato ' } else { '[ ] libero   ' })
        Write-Log "   $mark $($c.Label)"
    }
}

function Get-LockResult { if ($Script:Problems.Count -gt 0) { return 'INCOMPLETO' } else { return 'BLOCCATO' } }

function Lock-Students($Students, [string[]]$Exceptions, $Admins, [hashtable]$Cats) {
    $polPath = Join-Path $Script:GPU "$($Script:NonAdminSid)\User\Registry.pol"
    $entries = Read-PolFile $polPath
    $Script:Problems = @()
    Update-GptIni (Join-Path $Script:GPU "$($Script:NonAdminSid)\gpt.ini")   # Windows rilegge le regole al prossimo accesso
    Write-Log 'Cosa viene bloccato:'
    Write-CategoriesLog $Cats
    Write-Log "Blocchi agli account studenti ($($entries.Count) regole)..."
    foreach ($s in $Students) {
        $desk = Invoke-WithUserHive $s {
            param($root)
            Remove-PolicyKeys $root
            Set-PolEntriesInHive $root $entries
            try { Protect-PolicyKeys $root $s.Sid } catch { Add-Problem "$($s.Display): regole non protette - $($_.Exception.GetBaseException().Message)" }
            Clear-GPHistory $root
            $miss = @(Get-MissingEntries $root $entries)
            if ($miss.Count -eq 0) { Write-Log "   - $($s.Display): regole scritte e verificate" }
            else { Add-Problem "$($s.Display): $($miss.Count) regole non scritte: $((@($miss | ForEach-Object { $_.Name })) -join ', ')" }
            return (Get-DesktopPath $root $s)
        }
        if (-not $desk -and $s.ProfilePath) { $desk = Join-Path $s.ProfilePath 'Desktop' }
        if ($s.ProfilePath) { Set-DesktopLock $s $desk ([bool]$Cats['Desktop']) }
    }
    Write-Log 'Programmi, PowerShell e Microsoft Store...'
    Set-SoftwareRestriction $Exceptions $Students $Admins ([bool]$Cats['App']) ([bool]$Cats['PowerShell'])
    Set-StoreBlock ([bool]$Cats['Store']) $Students
    Remove-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoControlPanel' -ErrorAction SilentlyContinue
}

function Invoke-Applica {
    $lab = [string]$Script:Combo.SelectedItem
    if (-not $lab) { Show-Msg 'Scegli prima un laboratorio dal menu.' 'OK' 'Warning' | Out-Null; return }
    $labDir = Join-Path $Script:LabsDir $lab
    $pol = Join-Path $labDir "GroupPolicyUsers\$($Script:NonAdminSid)\User\Registry.pol"
    if (-not (Test-Path -LiteralPath $pol)) {
        Show-Msg "Nella cartella del laboratorio '$lab' mancano le regole per gli studenti:`r`n$pol" 'OK' 'Error' | Out-Null; return
    }
    $students = Get-Students; $admins = Get-Admins
    $names = $(if ($students) { ($students | ForEach-Object { $_.Display }) -join ', ' } else { 'nessuno per ora (crea l''account e poi premi di nuovo APPLICA)' })
    $state = Get-State
    $cats = Get-LabCategories $labDir
    $extra = ''
    if ($state.Laboratorio -and $state.Laboratorio -ne $lab) { $extra = "`r`n`r`nATTENZIONE: questo PC adesso usa le regole di '$($state.Laboratorio)'." }
    $si = @($Script:Categories | Where-Object { $cats[$_.Id] } | ForEach-Object { '   - ' + $_.Label }) -join "`r`n"
    $no = @($Script:Categories | Where-Object { -not $cats[$_.Id] } | ForEach-Object { '   - ' + $_.Label }) -join "`r`n"
    $catText = $(if ($si) { "Verrà bloccato:`r`n$si" } else { 'Non verrà bloccato niente.' })
    if ($no) { $catText += "`r`n`r`nResta libero:`r`n$no" }
    if ((Show-Msg "Applicare le regole di '$lab' a questo PC?`r`n`r`nStudenti: $names`r`n`r`n$catText$extra" 'YesNo' 'Question') -ne 'Yes') { return }
    Set-Busy 'Applico le regole...'

    Write-Log "===== APPLICA '$lab' ====="
    $null = Get-SitesFile $labDir   # crea l'elenco dei siti se il laboratorio non l'ha ancora
    $exc = Read-Exceptions $labDir
    if ($cats['App']) {
        Write-Log 'Controllo dei programmi che verrebbero bloccati...'
        $found = @(Find-BlockedPrograms $students $admins $exc)
        if ($found.Count -gt 0) {
            $r = Show-ExceptionsDialog $found $labDir $lab -BeforeApply
            if ($r -eq 'Cancel') { Write-Log 'Operazione annullata.'; return }
            $exc = Read-Exceptions $labDir
        } else { Write-Log '   Nessun programma da segnalare.' }
    }

    try {
        Write-Log 'Copia delle regole del laboratorio sul PC...'
        Copy-RulesToPC $labDir $cats
    } catch {
        Write-Log "   ! ERRORE: $($_.Exception.Message)"
        Show-Msg "Impossibile copiare le regole sul PC:`r`n$($_.Exception.Message)" 'OK' 'Error' | Out-Null
        return
    }
    Lock-Students $students $exc $admins $cats
    Save-State @{ Laboratorio = $lab; DataApplica = (Get-Date -Format 'dd/MM/yyyy HH:mm'); Stato = (Get-LockResult); Eccezioni = $exc; Categorie = $cats }
    Invoke-GpUpdate
    Update-Status
    Complete-Operation 'APPLICA'
    Request-Logoff $students
}

function Invoke-Sblocca {
    $students = Get-Students
    if ((Show-Msg "Togliere tutti i blocchi agli studenti di questo PC?`r`n`r`nRestano tolti finché non premi RIATTIVA." 'YesNo' 'Question') -ne 'Yes') { return }
    Set-Busy 'Tolgo i blocchi...'
    Write-Log '===== SBLOCCA ====='
    $Script:Problems = @()
    try {
        if (Test-Path -LiteralPath $Script:GPU) {
            if (Test-Path -LiteralPath $Script:GPUOff) { Remove-Item -LiteralPath $Script:GPUOff -Recurse -Force -ErrorAction Stop }
            Rename-Item -LiteralPath $Script:GPU -NewName 'GroupPolicyUsers_DISATTIVATO' -ErrorAction Stop
            Write-Log 'Regole studenti messe da parte (GroupPolicyUsers_DISATTIVATO).'
        } else { Write-Log 'Regole studenti già disattivate.' }
    } catch {
        Write-Log "   ! ERRORE: $($_.Exception.Message)"
        Show-Msg "Impossibile disattivare le regole:`r`n$($_.Exception.Message)" 'OK' 'Error' | Out-Null
        return
    }
    Write-Log 'Pulizia dei blocchi dagli account studenti...'
    foreach ($s in $students) {
        $desk = Invoke-WithUserHive $s {
            param($root)
            Remove-PolicyKeys $root
            Clear-GPHistory $root
            Write-Log "   - $($s.Display): blocchi tolti"
            return (Get-DesktopPath $root $s)
        }
        if (-not $desk -and $s.ProfilePath) { $desk = Join-Path $s.ProfilePath 'Desktop' }
        if ($s.ProfilePath) { Set-DesktopLock $s $desk $false }
    }
    Remove-SoftwareRestriction
    Set-StoreBlock $false @()
    Write-Log 'Blocco programmi e Microsoft Store disattivati.'
    Save-State @{ Stato = 'SBLOCCATO' }
    Invoke-GpUpdate
    Update-Status
    Complete-Operation 'SBLOCCA'
    Request-Logoff $students
}

function Invoke-Riattiva {
    $students = Get-Students; $admins = Get-Admins
    $state = Get-State
    $memoriaPersa = -not $state.Laboratorio -and $Script:Combo -and $Script:Combo.SelectedItem
    if ($memoriaPersa) { $state.Laboratorio = [string]$Script:Combo.SelectedItem; $state.Categorie = $null }
    # Riattiva rimette le scelte che erano applicate su questo PC (non quelle del menu)
    $cats = $state.Categorie
    if (-not $cats) {
        $cats = Get-DefaultCategories
        if ($state.Laboratorio -and (Test-Path -LiteralPath (Join-Path $Script:LabsDir $state.Laboratorio))) {
            $cats = Get-LabCategories (Join-Path $Script:LabsDir $state.Laboratorio)
        }
    }
    Set-Busy 'Rimetto i blocchi...'
    Write-Log '===== RIATTIVA ====='
    if ($memoriaPersa) {
        Write-Log "Questo PC non ricorda il suo laboratorio: uso spunte ed eccezioni di '$($state.Laboratorio)' (scelto nel menu)."
        Save-State @{ Laboratorio = $state.Laboratorio; DataApplica = (Get-Date -Format 'dd/MM/yyyy HH:mm') }
    }
    try {
        if (Test-Path -LiteralPath $Script:GPUOff) {
            if (Test-Path -LiteralPath $Script:GPU) { Remove-Item -LiteralPath $Script:GPU -Recurse -Force -ErrorAction Stop }
            Rename-Item -LiteralPath $Script:GPUOff -NewName 'GroupPolicyUsers' -ErrorAction Stop
            Write-Log 'Regole studenti di questo PC ripristinate.'
        } elseif (-not (Test-Path -LiteralPath $Script:GPU)) {
            $lab = $state.Laboratorio
            if (-not $lab -or -not (Test-Path -LiteralPath (Join-Path $Script:LabsDir $lab))) { $lab = [string]$Script:Combo.SelectedItem }
            if (-not $lab) { Show-Msg 'Su questo PC non ci sono blocchi da riattivare. Premi APPLICA.' 'OK' 'Warning' | Out-Null; return }
            if ((Show-Msg "Su questo PC non ci sono blocchi da riattivare.`r`nUso le regole di '$lab' dalla chiavetta?" 'YesNo' 'Question') -ne 'Yes') { return }
            if (-not $state.Categorie) { $cats = Get-LabCategories (Join-Path $Script:LabsDir $lab) }
            Copy-RulesToPC (Join-Path $Script:LabsDir $lab) $cats
            if (-not $state.Laboratorio) { Save-State @{ Laboratorio = $lab; DataApplica = (Get-Date -Format 'dd/MM/yyyy HH:mm') } }
            Write-Log "Regole copiate dal laboratorio '$lab'."
        } else { Write-Log 'Regole studenti già presenti.' }
    } catch {
        Write-Log "   ! ERRORE: $($_.Exception.Message)"
        Show-Msg "Impossibile ripristinare le regole:`r`n$($_.Exception.Message)" 'OK' 'Error' | Out-Null
        return
    }
    $exc = @($state.Eccezioni)
    if (-not $exc -and $state.Laboratorio) {
        $ld = Join-Path $Script:LabsDir $state.Laboratorio
        if (Test-Path -LiteralPath $ld) { $exc = Read-Exceptions $ld }
    }
    Lock-Students $students $exc $admins $cats
    Save-State @{ Stato = (Get-LockResult); Eccezioni = $exc; Categorie = $cats }
    Invoke-GpUpdate
    Update-Status
    Complete-Operation 'RIATTIVA'
    Request-Logoff $students
}

function Invoke-ControllaProgrammi {
    $lab = [string]$Script:Combo.SelectedItem
    if (-not $lab) { Show-Msg 'Scegli prima un laboratorio dal menu.' 'OK' 'Warning' | Out-Null; return }
    $labDir = Join-Path $Script:LabsDir $lab
    Write-Log "Controllo dei programmi che il blocco fermerebbe (laboratorio '$lab')..."
    $found = @(Find-BlockedPrograms (Get-Students) (Get-Admins) (Read-Exceptions $labDir))
    if ($found.Count -eq 0) {
        $exc = Read-Exceptions $labDir
        $r = Show-Msg ("Non ho trovato altri programmi da bloccare.`r`n`r`nProgrammi consentiti nel laboratorio '$lab':`r`n" +
                       $(if ($exc) { ($exc -join "`r`n") } else { '(nessuno)' }) + "`r`n`r`nVuoi modificare questo elenco?") 'YesNo' 'Information'
        if ($r -eq 'Yes') { Start-Process notepad.exe -ArgumentList "`"$(Join-Path $labDir 'eccezioni.txt')`"" }
        return
    }
    $null = Show-ExceptionsDialog $found $labDir $lab
    Write-Log "I programmi consentiti valgono su ogni PC dopo aver premuto APPLICA."
}

function Invoke-SitiBloccati {
    $lab = [string]$Script:Combo.SelectedItem
    if (-not $lab) { Show-Msg 'Scegli prima un laboratorio dal menu.' 'OK' 'Warning' | Out-Null; return }
    $f = Get-SitesFile (Join-Path $Script:LabsDir $lab)
    Write-Log "Elenco dei siti bloccati di '$lab': $f"
    # Aspetta la chiusura del Blocco note, poi aggiorna il confronto con la chiavetta
    $p = Start-Process notepad.exe -ArgumentList "`"$f`"" -PassThru
    while (-not $p.HasExited) { Wait-UI 300 }
    Write-Log "Siti bloccati di '$lab': $(@(Read-Sites (Join-Path $Script:LabsDir $lab)).Count). Valgono sui PC dopo APPLICA."
    Update-CategoryBoxes
    Update-Status
}

function Invoke-SalvaMaster {
    $src = $null
    if (Test-Path -LiteralPath $Script:GPU) { $src = $Script:GPU }
    elseif (Test-Path -LiteralPath $Script:GPUOff) {
        $src = $Script:GPUOff
        Show-Msg 'Questo PC è sbloccato: salvo le regole che c''erano prima dello sblocco.' | Out-Null
    } else { Show-Msg 'Su questo PC non ci sono regole da salvare.' 'OK' 'Warning' | Out-Null; return }

    $lab = [string]$Script:Combo.SelectedItem
    $r = 'No'
    if ($lab) {
        $r = Show-Msg ("Copiare le regole di questo PC sulla chiavetta?`r`n`r`n" +
                       "Sì = sostituisci le regole di '$lab' (conservo una copia di quelle vecchie)`r`n" +
                       "No = crea un laboratorio nuovo`r`nAnnulla = non fare niente") 'YesNoCancel' 'Question'
    }
    if ($r -eq 'Cancel') { return }
    if ($r -eq 'No') {
        $lab = [Microsoft.VisualBasic.Interaction]::InputBox('Nome del laboratorio nuovo (per esempio: Aula informatica)', 'BloccAvo', '')
        $lab = $lab.Trim()
        if (-not $lab) { return }
        if ($lab -match '[\\/:*?"<>|]') { Show-Msg 'Il nome non può contenere \ / : * ? " < > |' 'OK' 'Warning' | Out-Null; return }
        if (Test-Path -LiteralPath (Join-Path $Script:LabsDir $lab)) { Show-Msg "Il laboratorio '$lab' esiste già: selezionalo nel menu e scegli Sì." 'OK' 'Warning' | Out-Null; return }
    }
    $labDir = Join-Path $Script:LabsDir $lab
    $dest = Join-Path $labDir 'GroupPolicyUsers'
    try {
        New-Item -ItemType Directory -Force -Path $labDir | Out-Null
        if (Test-Path -LiteralPath $dest) {
            $bk = Join-Path $labDir ('Backup\GroupPolicyUsers_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
            New-Item -ItemType Directory -Force -Path (Split-Path $bk) | Out-Null
            Move-Item -LiteralPath $dest -Destination $bk -ErrorAction Stop
            Write-Log "Versione precedente salvata in: $bk"
        }
        Copy-Item -LiteralPath $src -Destination $dest -Recurse -Force -ErrorAction Stop
        if (-not (Test-Path -LiteralPath (Join-Path $labDir 'eccezioni.txt'))) {
            Set-Content -LiteralPath (Join-Path $labDir 'eccezioni.txt') -Encoding UTF8 -Value @(
                '# Eccezioni al blocco dei programmi per questo laboratorio.',
                '# Una cartella (o un file) per riga. %USERPROFILE% = cartella personale di ogni studente.', '')
        }
        Write-Log "Regole di questo PC salvate nel laboratorio '$lab'."
        Show-Msg "Regole salvate in '$lab'.`r`n`r`nOra premi APPLICA sugli altri PC." | Out-Null
    } catch {
        Write-Log "   ! ERRORE: $($_.Exception.Message)"
        Show-Msg "Errore durante il salvataggio:`r`n$($_.Exception.Message)" 'OK' 'Error' | Out-Null
    }
    Update-LabList $lab
    Update-Status
}

function Show-GpeditDialog {
    $entries = Get-GlobalUserPolicies
    $real = @($entries | Where-Object { -not $_.Name.StartsWith('**') })
    $d = New-Object System.Windows.Forms.Form
    $d.Text = 'BloccAvo - Regole che bloccano anche gli amministratori'
    $d.Size = New-Object System.Drawing.Size(760, 480)
    $d.StartPosition = 'CenterParent'
    $d.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
    $lbl = New-Object System.Windows.Forms.Label
    $lbl.SetBounds(12, 10, 720, 40)
    $lbl.Text = "Queste regole valgono per tutti, amministratori compresi (sono state messe con gpedit, parte Utente).`r`nScegli se lasciarle solo agli studenti o toglierle del tutto."
    $d.Controls.Add($lbl)
    $lb = New-Object System.Windows.Forms.ListBox
    $lb.SetBounds(12, 55, 720, 300)
    $lb.HorizontalScrollbar = $true
    foreach ($e in $real) { $null = $lb.Items.Add((Format-PolEntry $e)) }
    $d.Controls.Add($lb)
    $b1 = New-Object System.Windows.Forms.Button; $b1.SetBounds(12, 370, 240, 34);  $b1.Text = 'Lascia solo agli studenti'; $b1.DialogResult = 'Yes'
    $b2 = New-Object System.Windows.Forms.Button; $b2.SetBounds(262, 370, 200, 34); $b2.Text = 'Togli a tutti';        $b2.DialogResult = 'No'
    $b3 = New-Object System.Windows.Forms.Button; $b3.SetBounds(632, 370, 100, 34); $b3.Text = 'Chiudi';               $b3.DialogResult = 'Cancel'
    $note = New-Object System.Windows.Forms.Label; $note.SetBounds(12, 410, 720, 30)
    $note.Text = 'Prima salvo una copia in C:\ProgramData\GestioneLab\Backup.'
    foreach ($ctl in @($b1, $b2, $b3, $note)) { $d.Controls.Add($ctl) }
    $res = $d.ShowDialog()
    if ($res -eq 'Cancel') { return }
    $merge = ($res -eq 'Yes')

    Write-Log "===== GPEDIT: $(if ($merge) { 'SPOSTA AGLI STUDENTI' } else { 'TOGLI' }) ====="
    try {
        $bk = Join-Path $Script:DataDir ('Backup\GroupPolicy_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
        New-Item -ItemType Directory -Force -Path $bk | Out-Null
        Copy-Item -Path (Join-Path $Script:GPGlobal '*') -Destination $bk -Recurse -Force -ErrorAction Stop
        Write-Log "Copia di sicurezza: $bk"

        if ($merge) {
            $base = $Script:GPU
            if (-not (Test-Path -LiteralPath $base) -and (Test-Path -LiteralPath $Script:GPUOff)) { $base = $Script:GPUOff }
            $tpol = Join-Path $base "$($Script:NonAdminSid)\User\Registry.pol"
            $target = Read-PolFile $tpol
            $added = 0
            foreach ($e in $entries) {
                $dup = $target | Where-Object { $_.Key -ieq $e.Key -and $_.Name -ieq $e.Name }
                if (-not $dup) { $target.Add($e); $added++ }
            }
            Write-PolFile $tpol $target
            Update-GptIni (Join-Path $base "$($Script:NonAdminSid)\gpt.ini")
            Write-Log "Aggiunte $added regole a quelle degli studenti (le altre c'erano già)."
            if ($base -eq $Script:GPU) {
                $rEntries = Read-PolFile $tpol
                foreach ($s in (Get-Students)) {
                    $Script:Problems = @(); $null = Invoke-WithUserHive $s { param($root) Set-PolEntriesInHive $root $rEntries; Protect-PolicyKeys $root $s.Sid; Clear-GPHistory $root }
                }
            }
        }
        Remove-Item -LiteralPath (Join-Path $Script:GPGlobal 'User\Registry.pol') -Force -ErrorAction Stop
        Update-GptIni (Join-Path $Script:GPGlobal 'gpt.ini')
        Write-Log 'Regole tolte dalla parte Utente di gpedit.'
        foreach ($a in (Get-Admins)) {
            $null = Invoke-WithUserHive $a { param($root) Remove-PolEntriesFromHive $root $entries; Clear-GPHistory $root; Write-Log "   - $($a.Display): sbloccato" }
        }
        Invoke-GpUpdate
        Write-Log 'Fatto. Gli amministratori devono disconnettersi e rientrare per vedere la differenza.'
        if ($merge) { Write-Log "Nota: ora le regole di questo PC sono diverse dalla chiavetta. Se è il Master, usa Strumenti > 'Salva le regole di questo PC'." }
    } catch {
        Write-Log "   ! ERRORE: $($_.Exception.Message)"
        Show-Msg "Errore:`r`n$($_.Exception.Message)" 'OK' 'Error' | Out-Null
    }
    Update-Status
}

# =====================================================================
#  FINESTRA
# =====================================================================
function Update-LabList([string]$Select) {
    $Script:Combo.Items.Clear()
    foreach ($l in (Get-Labs)) { $null = $Script:Combo.Items.Add($l) }
    if (-not $Select) { $Select = Get-Setting 'UltimoLaboratorio' }
    if ($Select -and $Script:Combo.Items.Contains($Select)) { $Script:Combo.SelectedItem = $Select }
    elseif ($Script:Combo.Items.Count -gt 0) { $Script:Combo.SelectedIndex = 0 }
}

function Get-Color([int]$R, [int]$G, [int]$B) { return [System.Drawing.Color]::FromArgb($R, $G, $B) }
$Script:ColBlu      = Get-Color 37 99 235
$Script:ColBluScuro = Get-Color 30 64 175
$Script:ColVerde    = Get-Color 21 128 61
$Script:ColArancio  = Get-Color 194 65 12
$Script:ColRosso    = Get-Color 185 28 28
$Script:ColGrigio   = Get-Color 71 85 105
$Script:ColSfondo   = Get-Color 246 248 251

# Cosa mostrare nella fascia di stato e quale pulsante mettere in risalto
#   Tipo: BLOCCATO, SBLOCCATO, INCOMPLETO, PARZIALE, NUOVO     Confronto: UGUALE, DIVERSO, MANCANTE, IGNOTO, ''
function Get-StatusView([string]$Tipo, [string]$Confronto, $Diff, [string]$Laboratorio, [string]$Data, [string]$Mancanti) {
    $lab = ''
    if ($Laboratorio) { $lab = "Regole: $Laboratorio, applicate il $Data" }
    $usb = ''
    switch ($Confronto) {
        'UGUALE'   { $usb = 'uguali alla chiavetta' }
        'DIVERSO'  { $usb = "sulla chiavetta cambia: $(@($Diff) -join ', ')" }
        'MANCANTE' { $usb = 'laboratorio non presente sulla chiavetta' }
    }
    $riga = (@($lab, $usb) | Where-Object { $_ }) -join '   -   '
    switch ($Tipo) {
        'BLOCCATO' {
            $v = @{ Titolo = 'STUDENTI BLOCCATI'; Colore = $Script:ColVerde; Riga = $riga; Cosa = 'Tutto a posto. Per fare manutenzione premi SBLOCCA.'; Pulsante = 'SBLOCCA' }
            if ($Confronto -in @('DIVERSO', 'IGNOTO')) { $v.Cosa = 'Per usare le regole della chiavetta premi APPLICA.'; $v.Pulsante = 'APPLICA' }
        }
        'SBLOCCATO' {
            $v = @{ Titolo = 'STUDENTI SBLOCCATI'; Colore = $Script:ColArancio; Riga = $riga; Cosa = 'Finita la manutenzione premi RIATTIVA.'; Pulsante = 'RIATTIVA' }
            if ($Confronto -eq 'DIVERSO') { $v.Cosa = 'RIATTIVA rimette i blocchi di prima. Per usare le regole nuove premi APPLICA.' }
        }
        'INCOMPLETO' { $v = @{ Titolo = 'BLOCCO INCOMPLETO'; Colore = $Script:ColRosso; Riga = $(if ($Mancanti) { $Mancanti } else { 'L''ultima operazione non è riuscita del tutto.' }); Cosa = 'Premi RIATTIVA. Se succede ancora, guarda i Dettagli in basso.'; Pulsante = 'RIATTIVA' } }
        'PARZIALE'   { $v = @{ Titolo = 'BLOCCO PARZIALE'; Colore = $Script:ColRosso; Riga = 'Ci sono regole vecchie, non messe da BloccAvo.'; Cosa = 'Scegli il laboratorio e premi APPLICA.'; Pulsante = 'APPLICA' } }
        default      { $v = @{ Titolo = 'PC NON CONFIGURATO'; Colore = $Script:ColGrigio; Riga = 'Su questo PC non ci sono ancora blocchi per gli studenti.'; Cosa = 'Scegli il laboratorio e premi APPLICA.'; Pulsante = 'APPLICA' } }
    }
    return $v
}

function Set-Banner([string]$Titolo, [string]$Riga, [string]$Cosa, [System.Drawing.Color]$Colore) {
    $Script:Banner.BackColor = $Colore
    $Script:LblStato.Text = $Titolo; $Script:LblRegole.Text = $Riga; $Script:LblCosa.Text = $Cosa
}

# Durante un'operazione la fascia mostra cosa sta succedendo
function Set-Busy([string]$Titolo) {
    $Script:Busy = $true
    Set-Banner $Titolo '' 'Attendi, può richiedere un paio di minuti.' $Script:ColBluScuro
    $Script:Form.Refresh()
}

function Update-Status {
    $Script:Busy = $false
    $hasGPU = Test-Path -LiteralPath $Script:GPU
    $hasOff = Test-Path -LiteralPath $Script:GPUOff
    $srp    = Get-SoftwareRestrictionLevel
    $state  = Get-State

    # Verifica reale: se uno studente è collegato, controlla che le regole ci siano davvero
    $missTxt = ''
    if ($hasGPU) {
        $pcEntries = Read-PolFile (Join-Path $Script:GPU "$($Script:NonAdminSid)\User\Registry.pol")
        foreach ($s in (Get-Students)) {
            $r = $null
            try { $r = [Microsoft.Win32.Registry]::Users.OpenSubKey($s.Sid) } catch {}
            if (-not $r) { continue }
            try { $n = @(Get-MissingEntries $r $pcEntries).Count; if ($n) { $missTxt += "$($s.Display): regole mancanti $n. " } } finally { $r.Close() }
        }
    }

    if     ($hasGPU -and ($state.Stato -eq 'INCOMPLETO' -or $missTxt)) { $tipo = 'INCOMPLETO' }
    elseif ($hasGPU -and ($state.Stato -eq 'BLOCCATO' -or $srp -eq 0)) { $tipo = 'BLOCCATO' }
    elseif ($hasOff -and -not $hasGPU) { $tipo = 'SBLOCCATO' }
    elseif ($hasGPU) { $tipo = 'PARZIALE' }
    else { $tipo = 'NUOVO' }

    # Confronto con la chiavetta: regole, scelte di blocco, eccezioni
    $cmp = ''; $diff = @()
    $pcDir = $(if ($hasGPU) { $Script:GPU } elseif ($hasOff) { $Script:GPUOff } else { $null })
    if ($state.Laboratorio -and $pcDir) {
        $labDir = Join-Path $Script:LabsDir $state.Laboratorio
        if (-not (Test-Path -LiteralPath $labDir)) { $cmp = 'MANCANTE' }
        else {
            $labCats = Get-LabCategories $labDir
            $labPol  = Join-Path $labDir "GroupPolicyUsers\$($Script:NonAdminSid)\User\Registry.pol"
            $pcPol   = Join-Path $pcDir "$($Script:NonAdminSid)\User\Registry.pol"
            if ((Get-EntriesSignature (Build-PolEntries (Read-PolFile $labPol) $labCats (Read-Sites $labDir))) -ne (Get-EntriesSignature (Read-PolFile $pcPol))) { $diff += 'regole' }
            if (-not $state.Categorie -or ((ConvertTo-CatList $state.Categorie) -join '|') -ne ((ConvertTo-CatList $labCats) -join '|')) { $diff += 'cosa bloccare' }
            if (((@($state.Eccezioni) | Sort-Object) -join '|') -ne ((@(Read-Exceptions $labDir) | Sort-Object) -join '|')) { $diff += 'programmi consentiti' }
            $cmp = $(if ($diff.Count -eq 0) { 'UGUALE' } else { 'DIVERSO' })
        }
    } elseif ($pcDir) { $cmp = 'IGNOTO' }

    $v = Get-StatusView $tipo $cmp $diff ([string]$state.Laboratorio) ([string]$state.Data) $missTxt.Trim()
    if ($tipo -ne 'INCOMPLETO' -and $state.Laboratorio -and $Script:Combo.SelectedItem -and [string]$Script:Combo.SelectedItem -ne $state.Laboratorio) {
        $v.Cosa = "Attenzione: nel menu c'è '$($Script:Combo.SelectedItem)', ma questo PC usa '$($state.Laboratorio)'."
    }
    Set-Banner $v.Titolo $v.Riga $v.Cosa $v.Colore
    foreach ($k in $Script:BigButtons.Keys) { Set-BigButtonStyle $Script:BigButtons[$k] ($k -eq $v.Pulsante) }

    $users = Get-LabUsers
    $students = @($users | Where-Object { $_.Enabled -and -not $_.IsAdmin })
    $sessions = Get-StudentSessions $students
    $sList = @($students | ForEach-Object {
        $n = $_.Display
        if (@($sessions.Values) -contains $n) { $n += ' - collegato' } elseif (-not $_.ProfilePath) { $n += ' - mai usato' }
        $n })
    $aList = @($users | Where-Object { $_.IsAdmin -and $_.Enabled } | ForEach-Object { $_.Display })
    $Script:LblAccount.Text = 'Account studenti: ' + $(if ($sList) { $sList -join ', ' } else { 'nessuno' }) +
                              "`r`nAmministratori (sempre liberi): " + $(if ($aList) { $aList -join ', ' } else { '?' })

    $g = @(Get-GlobalUserPolicies | Where-Object { -not $_.Name.StartsWith('**') })
    $Script:HasGpedit = ($g.Count -gt 0)
    $Script:LnkGpedit.Text = "Attenzione: $($g.Count) regole bloccano anche gli amministratori. Clicca per vederle."
    $Script:LnkGpedit.Visible = $Script:HasGpedit
    Set-Layout
}

# Mostra nelle spunte le scelte del laboratorio selezionato
function Update-CategoryBoxes {
    $lab = [string]$Script:Combo.SelectedItem
    $Script:LoadingCats = $true
    try {
        if (-not $lab) {
            foreach ($cb in $Script:CatBoxes.Values) { $cb.Enabled = $false }
            return
        }
        $labDir = Join-Path $Script:LabsDir $lab
        $cats = Get-LabCategories $labDir
        $labEntries = @()
        try { $l = Read-PolFile (Join-Path $labDir "GroupPolicyUsers\$($Script:NonAdminSid)\User\Registry.pol"); $labEntries = $l.ToArray() } catch {}
        $Script:Sections['Categorie'].Titolo = "Cosa bloccare agli studenti ($(Get-CategorySummary $cats))"
        foreach ($c in $Script:Categories) {
            $cb = $Script:CatBoxes[$c.Id]
            $cb.Enabled = $true
            $cb.Checked = [bool]$cats[$c.Id]
            # suggerimento: descrizione + regole del laboratorio in questa categoria
            $mine = @($labEntries | Where-Object { -not $_.Name.StartsWith('**') -and (Get-EntryCategory $_) -eq $c.Id })
            $tip = $c.Tip
            if ($c.Id -eq 'Siti') { $tip += "`r`n`r`nSiti nell'elenco di questo laboratorio: $(@(Read-Sites $labDir).Count)" }
            if ($mine.Count -gt 0) { $tip += "`r`n`r`nRegole del laboratorio:`r`n - " + ((@($mine | ForEach-Object { Format-PolEntry $_ })) -join "`r`n - ") }
            elseif ($c.Id -eq 'Altre') { $tip += "`r`n`r`n(in questo laboratorio non ce ne sono)" }
            $Script:Tips.SetToolTip($cb, $tip)
        }
        Set-Layout
    } finally { $Script:LoadingCats = $false }
}

# Salva sulla chiavetta le spunte del laboratorio selezionato
function Save-CategoryBoxes {
    if ($Script:LoadingCats) { return }
    $lab = [string]$Script:Combo.SelectedItem
    if (-not $lab) { return }
    $cats = @{}
    foreach ($c in $Script:Categories) { $cats[$c.Id] = $Script:CatBoxes[$c.Id].Checked }
    try {
        Set-LabCategories (Join-Path $Script:LabsDir $lab) $cats
        $Script:Sections['Categorie'].Titolo = "Cosa bloccare agli studenti ($(Get-CategorySummary $cats))"
        Write-Log "Scelte del laboratorio '$lab' salvate ($(Get-CategorySummary $cats)). Premi APPLICA per metterle su questo PC."
    } catch {
        Write-Log "! Impossibile salvare le scelte sulla chiavetta: $($_.Exception.Message)"
        Show-Msg 'Non riesco a salvare le spunte: controlla che la chiavetta sia collegata e non protetta.' 'OK' 'Error' | Out-Null
    }
    Update-Status
}

function Invoke-Safely([scriptblock]$Action) {
    $Script:Form.UseWaitCursor = $true
    foreach ($b in $Script:ActionButtons) { $b.Enabled = $false }
    try { & $Action }
    catch {
        Write-Log "! ERRORE IMPREVISTO: $($_.Exception.Message)"
        Show-Msg "Qualcosa è andato storto:`r`n`r`n$($_.Exception.Message)" 'OK' 'Error' | Out-Null
    } finally {
        if ($Script:Busy) { $Script:Busy = $false; try { Update-Status } catch {} }
        foreach ($b in $Script:ActionButtons) { $b.Enabled = $true }
        $Script:Form.UseWaitCursor = $false
    }
}

function New-Label([int]$X, [int]$Y, [int]$W, [int]$H, [string]$Text, [single]$Size = 9.5, [string]$Style = 'Regular') {
    $l = New-Object System.Windows.Forms.Label
    $l.SetBounds($X, $Y, $W, $H); $l.Text = $Text; $l.AutoEllipsis = $true; $l.UseMnemonic = $false
    $l.Font = New-Object System.Drawing.Font('Segoe UI', $Size, [System.Drawing.FontStyle]$Style)
    return $l
}

function New-SmallButton([int]$X, [int]$Y, [int]$W, [string]$Text) {
    $b = New-Object System.Windows.Forms.Button
    $b.SetBounds($X, $Y, $W, 34); $b.Text = $Text
    $b.FlatStyle = 'Flat'; $b.BackColor = [System.Drawing.Color]::White; $b.ForeColor = $Script:ColBluScuro
    $b.FlatAppearance.BorderColor = Get-Color 203 213 225
    $b.Cursor = [System.Windows.Forms.Cursors]::Hand
    return $b
}

# Pulsante grande con titolo e riga di spiegazione
function New-BigButton([string]$Titolo, [string]$Riga, [int]$X, [int]$Y) {
    $b = New-Object System.Windows.Forms.Button
    $b.SetBounds($X, $Y, 220, 74)
    $b.AccessibleName = "$Titolo. $Riga"
    $b.Tag = @{ Titolo = $Titolo; Riga = $Riga; Testo = $Script:ColBluScuro }
    $b.FlatStyle = 'Flat'
    $b.Cursor = [System.Windows.Forms.Cursors]::Hand
    $b.Add_Paint({
        param($snd, $e)
        $t = $snd.Tag
        $col = $(if ($snd.Enabled) { $t.Testo } else { [System.Drawing.Color]::Silver })
        $fl = [System.Windows.Forms.TextFormatFlags]'HorizontalCenter, VerticalCenter'
        $r1 = New-Object System.Drawing.Rectangle(0, 12, $snd.Width, 28)
        $r2 = New-Object System.Drawing.Rectangle(0, 42, $snd.Width, 20)
        [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, $t.Titolo, $Script:FontBig, $r1, $col, $fl)
        [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, $t.Riga, $Script:FontSub, $r2, $col, $fl)
    })
    return $b
}

function Set-BigButtonStyle($Button, [bool]$Primario) {
    if ($Primario) { $Button.BackColor = $Script:ColBlu; $Button.Tag.Testo = [System.Drawing.Color]::White; $Button.FlatAppearance.BorderColor = $Script:ColBlu }
    else { $Button.BackColor = [System.Drawing.Color]::White; $Button.Tag.Testo = $Script:ColBluScuro; $Button.FlatAppearance.BorderColor = Get-Color 191 207 235 }
    $Button.Invalidate()
}

# --- Riquadri richiudibili (uno aperto alla volta) ---
function New-Section([string]$Id, [string]$Titolo, [int]$Altezza) {
    $h = New-Object System.Windows.Forms.Button
    $h.Size = New-Object System.Drawing.Size(688, 34)
    $h.TextAlign = 'MiddleLeft'; $h.FlatStyle = 'Flat'; $h.BackColor = [System.Drawing.Color]::White
    $h.FlatAppearance.BorderColor = Get-Color 226 232 240
    $h.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
    $h.Cursor = [System.Windows.Forms.Cursors]::Hand
    $h.UseMnemonic = $false
    $h.Tag = $Id
    $h.Add_Click({ if ($Script:OpenSection -eq $this.Tag) { Open-Section '' } else { Open-Section $this.Tag } })
    $p = New-Object System.Windows.Forms.Panel
    $p.Size = New-Object System.Drawing.Size(688, $Altezza)
    $p.BackColor = [System.Drawing.Color]::White
    $p.Visible = $false
    $Script:Sections[$Id] = @{ Header = $h; Panel = $p; Titolo = $Titolo; Altezza = $Altezza }
    $Script:Form.Controls.Add($h); $Script:Form.Controls.Add($p)
    return $p
}

function Open-Section([string]$Id) {
    if (-not $Script:Form -or -not $Script:Sections) { return }
    $Script:OpenSection = $Id
    Set-Layout
}

function Set-Layout {
    $y = 340
    if ($Script:HasGpedit) { $y += 26 }
    $Script:Form.SuspendLayout()
    foreach ($id in @($Script:Sections.Keys)) {
        $s = $Script:Sections[$id]
        $open = ($Script:OpenSection -eq $id)
        $s.Header.Text = "  $(if ($open) { [char]0x25BC } else { [char]0x25B6 })  $($s.Titolo)"
        $s.Header.Location = New-Object System.Drawing.Point(16, $y); $y += 33
        $s.Panel.Visible = $open
        if ($open) { $s.Panel.Location = New-Object System.Drawing.Point(16, $y); $y += $s.Altezza }
        $y += 8
    }
    $Script:Form.ClientSize = New-Object System.Drawing.Size(720, ($y + 8))
    $Script:Form.ResumeLayout()
    # la finestra non deve uscire dal fondo dello schermo
    $wa = [System.Windows.Forms.Screen]::FromControl($Script:Form).WorkingArea
    if ($Script:Form.Visible -and $Script:Form.Bottom -gt $wa.Bottom) { $Script:Form.Top = [math]::Max($wa.Top, $wa.Bottom - $Script:Form.Height) }
}

function Show-MainWindow {
    [System.Windows.Forms.Application]::EnableVisualStyles()
    $f = New-Object System.Windows.Forms.Form
    $Script:Edition = ''
    try { $Script:Edition = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption -replace '^Microsoft\s+', '' } catch {}
    $f.Text = "BloccAvo $($Script:Version)"
    $f.ClientSize = New-Object System.Drawing.Size(720, 480)
    $f.StartPosition = 'CenterScreen'
    $f.FormBorderStyle = 'FixedSingle'
    $f.MaximizeBox = $false
    $f.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
    $f.BackColor = $Script:ColSfondo
    $Script:Form = $f
    $Script:FontBig = New-Object System.Drawing.Font('Segoe UI', 14, [System.Drawing.FontStyle]::Bold)
    $Script:FontSub = New-Object System.Drawing.Font('Segoe UI', 9)
    $Script:Sections = [ordered]@{}
    $Script:OpenSection = ''
    $Script:Busy = $false
    $Script:HasGpedit = $false
    $Script:Tips = New-Object System.Windows.Forms.ToolTip
    $Script:Tips.AutoPopDelay = 30000

    # --- Intestazione ---
    $t = New-Label 12 6 130 40 'BloccAvo' 18 'Bold'; $t.ForeColor = $Script:ColBluScuro
    $ver = New-Label 140 20 120 20 "versione $($Script:Version)" 8.5; $ver.ForeColor = $Script:ColGrigio
    $f.Controls.Add($ver)
    $pc = New-Label 320 8 384 38 "PC: $env:COMPUTERNAME`r`n$($Script:Edition)" 8.5
    $pc.TextAlign = 'MiddleRight'; $pc.ForeColor = $Script:ColGrigio

    # --- Fascia di stato ---
    $Script:Banner = New-Object System.Windows.Forms.Panel
    $Script:Banner.SetBounds(16, 50, 688, 112); $Script:Banner.BackColor = $Script:ColGrigio
    $Script:LblStato  = New-Label 12 8 660 42 'Controllo in corso...' 20 'Bold'
    $Script:LblRegole = New-Label 16 52 656 24 '' 10
    $Script:LblCosa   = New-Label 16 78 656 24 '' 10 'Bold'
    foreach ($l in @($Script:LblStato, $Script:LblRegole, $Script:LblCosa)) { $l.ForeColor = [System.Drawing.Color]::White; $Script:Banner.Controls.Add($l) }

    # --- Laboratorio ---
    $lblLab = New-Label 14 178 90 24 'Laboratorio:'
    $Script:Combo = New-Object System.Windows.Forms.ComboBox
    $Script:Combo.SetBounds(104, 174, 280, 28); $Script:Combo.DropDownStyle = 'DropDownList'
    $lblUsb = New-Label 396 178 308 24 "Cartella: $($Script:Root)" 8.5
    $lblUsb.TextAlign = 'TopRight'; $lblUsb.ForeColor = $Script:ColGrigio

    # --- Pulsanti grandi ---
    $bApplica  = New-BigButton 'APPLICA'  'Carica le regole dalla chiavetta' 16  212
    $bSblocca  = New-BigButton 'SBLOCCA'  'Libera il PC per manutenzione'    250 212
    $bRiattiva = New-BigButton 'RIATTIVA' 'Rimette i blocchi di prima'       484 212
    $Script:BigButtons = @{ APPLICA = $bApplica; SBLOCCA = $bSblocca; RIATTIVA = $bRiattiva }
    foreach ($b in $Script:BigButtons.Values) { Set-BigButtonStyle $b $false }

    # --- Account e avviso ---
    $Script:LblAccount = New-Label 14 294 690 38 '' 9; $Script:LblAccount.ForeColor = $Script:ColGrigio
    $Script:LnkGpedit = New-Object System.Windows.Forms.LinkLabel
    $Script:LnkGpedit.SetBounds(14, 336, 690, 24); $Script:LnkGpedit.LinkColor = $Script:ColRosso
    $Script:LnkGpedit.Visible = $false
    foreach ($c in @($t, $pc, $Script:Banner, $lblLab, $Script:Combo, $lblUsb, $bApplica, $bSblocca, $bRiattiva, $Script:LblAccount, $Script:LnkGpedit)) { $f.Controls.Add($c) }

    # --- Cosa bloccare ---
    $rows = [math]::Ceiling($Script:Categories.Count / 2)
    $pCat = New-Section 'Categorie' 'Cosa bloccare agli studenti' (10 + $rows * 27 + 50)
    $Script:CatBoxes = @{}
    $i = 0
    foreach ($c in $Script:Categories) {
        $cb = New-Object System.Windows.Forms.CheckBox
        $cb.SetBounds((14 + [math]::Floor($i / $rows) * 336), (10 + ($i % $rows) * 27), 328, 25)
        $cb.Text = $c.Label; $cb.UseMnemonic = $false
        $cb.Add_CheckedChanged({ Save-CategoryBoxes })
        $Script:CatBoxes[$c.Id] = $cb
        $pCat.Controls.Add($cb)
        $i++
    }
    $n = New-Label 12 (10 + $rows * 27 + 6) 660 38 "Le spunte valgono per tutto il laboratorio e si salvano da sole sulla chiavetta.`r`nPer metterle su un PC premi APPLICA su quel PC." 8.5
    $n.ForeColor = $Script:ColGrigio
    $pCat.Controls.Add($n)

    # --- Strumenti ---
    $pTool = New-Section 'Strumenti' 'Strumenti' 178
    $bCheck  = New-SmallButton 14 12 220 'Programmi consentiti'
    $bSites  = New-SmallButton 14 52 220 'Siti bloccati'
    $bMaster = New-SmallButton 14 92 220 'Salva le regole di questo PC'
    $bWin    = New-SmallButton 14 132 220 'Apri Winhance'
    $l1 = New-Label 246 19 430 22 'Vedi quali programmi verrebbero bloccati e scegli quali consentire.' 9
    $l4 = New-Label 246 59 430 22 "Modifica l'elenco dei siti vietati in Chrome ed Edge." 9
    $l2 = New-Label 246 99 430 22 'Solo dal PC Master: copia le sue regole sulla chiavetta.' 9
    $l3 = New-Label 246 139 430 22 'Toglie le app di Windows che non servono.' 9
    $Script:Winhance = Get-ChildItem -LiteralPath $Script:Root -Filter 'Winhance*.exe' -Recurse -Depth 2 -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $Script:Winhance) { $bWin.Visible = $false; $l3.Visible = $false; $Script:Sections['Strumenti'].Altezza = 138; $pTool.Height = 138 }
    foreach ($c in @($bCheck, $bSites, $bMaster, $bWin, $l1, $l4, $l2, $l3)) { $pTool.Controls.Add($c) }

    # --- Dettagli ---
    $pLog = New-Section 'Dettagli' 'Dettagli delle operazioni' 212
    $Script:LogBox = New-Object System.Windows.Forms.TextBox
    $Script:LogBox.SetBounds(8, 8, 670, 154)
    $Script:LogBox.Multiline = $true; $Script:LogBox.ReadOnly = $true; $Script:LogBox.ScrollBars = 'Vertical'
    $Script:LogBox.Font = New-Object System.Drawing.Font('Consolas', 9)
    $Script:LogBox.BackColor = $Script:ColSfondo
    $bCopy = New-SmallButton 8 168 180 'Copia questo testo'
    $bCopy.Add_Click({ if ($Script:LogBox.Text) { try { [System.Windows.Forms.Clipboard]::SetText($Script:LogBox.Text) } catch {} } })
    $pLog.Controls.Add($Script:LogBox); $pLog.Controls.Add($bCopy)

    $Script:ActionButtons = @($bApplica, $bSblocca, $bRiattiva, $bCheck, $bSites, $bMaster, $bWin, $pCat, $Script:Combo)
    $bSites.Add_Click({ Invoke-Safely { Invoke-SitiBloccati } })

    $bApplica.Add_Click({  Invoke-Safely { Invoke-Applica } })
    $bSblocca.Add_Click({  Invoke-Safely { Invoke-Sblocca } })
    $bRiattiva.Add_Click({ Invoke-Safely { Invoke-Riattiva } })
    $bCheck.Add_Click({    Invoke-Safely { Invoke-ControllaProgrammi } })
    $bMaster.Add_Click({   Invoke-Safely { Invoke-SalvaMaster; Update-CategoryBoxes } })
    $bWin.Add_Click({ Start-Process -FilePath $Script:Winhance.FullName })
    $Script:LnkGpedit.Add_LinkClicked({ Invoke-Safely { Show-GpeditDialog } })
    $Script:Combo.Add_SelectedIndexChanged({
        if ($Script:Combo.SelectedItem) { Set-Setting 'UltimoLaboratorio' ([string]$Script:Combo.SelectedItem) }
        Update-CategoryBoxes
        if ($Script:Ready) { Invoke-Safely { Update-Status } }
    })
    # Non si chiude a metà di un'operazione
    $f.Add_FormClosing({
        param($snd, $e)
        if ($Script:Busy -and $e.CloseReason -eq 'UserClosing') { $e.Cancel = $true }
    })

    $f.Add_Shown({
        Update-LabList $null
        if ($Script:Combo.Items.Count -eq 0) { Write-Log "Nessun laboratorio trovato in $($Script:LabsDir)." }
        Update-CategoryBoxes
        Invoke-Safely { Update-Status }
        $Script:Ready = $true
        Write-Log 'Pronto.'
    })
    Set-Layout
    [void]$f.ShowDialog()
}

if (-not $Test) { Show-MainWindow }
