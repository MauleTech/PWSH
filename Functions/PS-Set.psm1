Function Set-AutoLogon {
	param (
		[String]$Username = 'MTLocal',
		[String]$Password
	)
	Write-Host "Set autologon"
	#Registry path declaration
	$RegPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
	#setting registry values
	Set-ItemProperty $RegPath "AutoAdminLogon" -Value "1" -type String
	Set-ItemProperty $RegPath "DefaultUsername" -Value $Username -type String
	Set-ItemProperty $RegPath "DefaultPassword" -Value $Password -type String
	Set-ItemProperty $RegPath "AutoLogonCount" -Value "1" -type DWord
	Write-Host "End of Set autologon"
}

Function Set-AutoServiceStartTask {
<#
	.SYNOPSIS
		Schedules Invoke-StartService.ps1 to start stopped automatic services after boot and on a repeating interval.
	.DESCRIPTION
		For servers where some services (Duo Authentication Proxy, Azure AD Sync / Entra Connect, 3CX
		and so on) fail to start at boot but start fine a few minutes later.

		This function:
		  1. Copies Invoke-StartService.ps1 from the local PWSH clone (or downloads it from GitHub) into
		     $env:ProgramFiles\MauleTech\StartService. That folder is limited to Administrators and
		     SYSTEM for writing, because the task runs the script as SYSTEM. A script in a folder that
		     standard users can change (such as C:\IT, which inherits write access from C:\) would let
		     any signed-in user run code as SYSTEM.
		  2. Checks the copied script's Authenticode signature (Maule Technologies) before using it.
		  3. Registers the scheduled task 'MauleTech-StartAutoServices', running as SYSTEM, that fires
		     -BootDelayMinutes after boot and then every -IntervalMinutes until the next reboot.

		Results are logged to $env:ProgramFiles\MauleTech\StartService\Logs\Invoke-StartService.log
		and to the Application event log (source 'MauleTech-StartService', event 1000 = started,
		1001 = failed to start). The task's Last Run Result is 0x1 when a service could not be started.

		Run it again to change settings; it replaces the existing task and refreshes the script.
		Note: the task will restart any automatic service an admin stops on purpose. Disable the task
		for maintenance windows (Disable-ScheduledTask -TaskName 'MauleTech-StartAutoServices').
	.PARAMETER BootDelayMinutes
		Minutes after boot before the first run. Defaults to 15. Range 1-120.
	.PARAMETER IntervalMinutes
		Minutes between runs after the first. Defaults to 60. Range 15-1440.
	.PARAMETER ExcludeService
		Extra service names or display names (wildcards allowed) the task should never start, on top of
		the built-in run-once list in Invoke-StartService.ps1.
	.PARAMETER PriorityService
		Service names or display names (wildcards allowed) to start first, in order. If omitted, the
		script default is used (Duo Authentication Proxy, ADSync, 3CX*).
	.PARAMETER TimeoutSeconds
		How long the script waits for each service to reach Running. Defaults to 60. Range 5-600.
	.PARAMETER SourcePath
		Path to a specific copy of Invoke-StartService.ps1 to install. By default the copy in the local
		PWSH clone ($PWSHFolder) is used, or it is downloaded from GitHub if there is no clone.
	.PARAMETER AllowUnsigned
		Install the script even if its signature is not a valid Maule Technologies signature. Only use
		this for testing a branch that has not been signed yet.
	.PARAMETER RunNow
		Start the task once immediately after creating it.
	.PARAMETER Remove
		Remove the scheduled task and the installed script. The log folder is kept.
	.EXAMPLE
		Set-AutoServiceStartTask
		Runs the check 15 minutes after every boot, then every hour.
	.EXAMPLE
		Set-AutoServiceStartTask -ExcludeService 'SomeVendorUpdater*' -RunNow
		Adds an exclusion and runs the check right away.
	.EXAMPLE
		Set-AutoServiceStartTask -BootDelayMinutes 10 -IntervalMinutes 30 -PriorityService 'DuoAuthProxy','ADSync'
		Runs sooner and more often, and starts only Duo and ADSync ahead of everything else.
	.EXAMPLE
		Set-AutoServiceStartTask -Remove
		Removes the scheduled task and the installed script.
	.NOTES
		Requires an elevated session and the ScheduledTasks module (Windows Server 2012 or later).
#>
	[CmdletBinding(DefaultParameterSetName = 'Register')]
	param (
		[Parameter(ParameterSetName = 'Register')]
		[ValidateRange(1, 120)]
		[int]$BootDelayMinutes = 15,

		[Parameter(ParameterSetName = 'Register')]
		[ValidateRange(15, 1440)]
		[int]$IntervalMinutes = 60,

		[Parameter(ParameterSetName = 'Register')]
		[string[]]$ExcludeService,

		[Parameter(ParameterSetName = 'Register')]
		[string[]]$PriorityService,

		[Parameter(ParameterSetName = 'Register')]
		[ValidateRange(5, 600)]
		[int]$TimeoutSeconds = 60,

		[Parameter(ParameterSetName = 'Register')]
		[string]$SourcePath,

		[Parameter(ParameterSetName = 'Register')]
		[switch]$AllowUnsigned,

		[Parameter(ParameterSetName = 'Register')]
		[switch]$RunNow,

		[Parameter(Mandatory = $true, ParameterSetName = 'Remove')]
		[switch]$Remove
	)

	$TaskName       = 'MauleTech-StartAutoServices'
	$InstallDir     = Join-Path $env:ProgramFiles 'MauleTech\StartService'
	$ScriptFile     = Join-Path $InstallDir 'Invoke-StartService.ps1'
	$LogFile        = Join-Path $InstallDir 'Logs\Invoke-StartService.log'
	$DownloadUrl    = 'https://raw.githubusercontent.com/MauleTech/PWSH/refs/heads/main/Scripts/Server-Reboots/Invoke-StartService.ps1'
	$ExpectedSigner = 'Maule Technologies'
	$PowerShellExe  = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

	$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
		[Security.Principal.WindowsBuiltInRole]::Administrator)
	if (-not $IsAdmin) {
		Write-Host "Administrator privileges are required." -ForegroundColor Red
		return
	}
	if (-not (Get-Command -Name Register-ScheduledTask -ErrorAction SilentlyContinue)) {
		Write-Host "The ScheduledTasks module is not available. Windows Server 2012 or later is required." -ForegroundColor Red
		return
	}

	#region Remove
	if ($PSCmdlet.ParameterSetName -eq 'Remove') {
		if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
			try {
				Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
				Write-Host "Scheduled task '$TaskName' removed." -ForegroundColor Green
			} catch {
				Write-Host "Failed to remove scheduled task '$TaskName': $($_.Exception.Message)" -ForegroundColor Red
				return
			}
		} else {
			Write-Host "Scheduled task '$TaskName' does not exist." -ForegroundColor Yellow
		}
		if (Test-Path -LiteralPath $ScriptFile) {
			Remove-Item -LiteralPath $ScriptFile -Force -ErrorAction SilentlyContinue
			Write-Host "Removed $ScriptFile" -ForegroundColor Green
		}
		if (Test-Path -LiteralPath (Split-Path $LogFile -Parent)) {
			Write-Host "Logs kept in $(Split-Path $LogFile -Parent)" -ForegroundColor Cyan
		}
		return
	}
	#endregion

	#region Validate input
	# Names end up inside single-quoted strings in the task's command line. Allow printable ASCII
	# only (PowerShell also treats Unicode curly quotes as quote characters) and no quote marks.
	foreach ($Name in @($ExcludeService) + @($PriorityService)) {
		if ($null -eq $Name) { continue }
		if (($Name -notmatch '^[\x20-\x7E]+$') -or ($Name -match "['""``]") -or [string]::IsNullOrWhiteSpace($Name)) {
			Write-Host "Invalid service name or pattern: '$Name'. Use plain ASCII with no quote characters." -ForegroundColor Red
			return
		}
	}
	#endregion

	#region Find the source script
	$UseDownload = $false
	if ($SourcePath) {
		if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
			Write-Host "SourcePath not found: $SourcePath" -ForegroundColor Red
			return
		}
	} elseif ((Test-Path Variable:PWSHFolder) -and $Global:PWSHFolder -and
		(Test-Path -LiteralPath (Join-Path $Global:PWSHFolder 'Scripts\Server-Reboots\Invoke-StartService.ps1'))) {
		$SourcePath = Join-Path $Global:PWSHFolder 'Scripts\Server-Reboots\Invoke-StartService.ps1'
	} else {
		$UseDownload = $true
	}
	#endregion

	#region Create the protected install folder
	# Administrators and SYSTEM get full control, Users get read and execute, nothing is inherited.
	try {
		$Acl = New-Object System.Security.AccessControl.DirectorySecurity
		$Acl.SetAccessRuleProtection($true, $false)
		$Inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
		$Propagate = [System.Security.AccessControl.PropagationFlags]::None
		foreach ($Rule in @(@('S-1-5-32-544', 'FullControl'), @('S-1-5-18', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
			$Sid = New-Object System.Security.Principal.SecurityIdentifier($Rule[0])
			$Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($Sid, $Rule[1], $Inherit, $Propagate, 'Allow')))
		}
		$Acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
		if (-not (Test-Path -LiteralPath $InstallDir)) {
			New-Item -ItemType Directory -Path $InstallDir -Force -ErrorAction Stop | Out-Null
		}
		Set-Acl -LiteralPath $InstallDir -AclObject $Acl -ErrorAction Stop
		$LogDir = Split-Path $LogFile -Parent
		if (-not (Test-Path -LiteralPath $LogDir)) {
			New-Item -ItemType Directory -Path $LogDir -Force -ErrorAction Stop | Out-Null
		}
	} catch {
		Write-Host "Could not create or secure $InstallDir : $($_.Exception.Message)" -ForegroundColor Red
		return
	}
	#endregion

	#region Install and verify the script
	# Keep the .ps1 extension: Get-AuthenticodeSignature picks how to read the signature from the
	# extension, and reports UnknownError for one it does not recognize (such as .new).
	$Staging = Join-Path $InstallDir 'Invoke-StartService.staging.ps1'
	try {
		if ($UseDownload) {
			Write-Host "Downloading Invoke-StartService.ps1 from GitHub..." -ForegroundColor Cyan
			[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
			$ProgressPreference = 'SilentlyContinue'
			Invoke-WebRequest -Uri $DownloadUrl -OutFile $Staging -UseBasicParsing -ErrorAction Stop
		} else {
			Write-Host "Copying Invoke-StartService.ps1 from $SourcePath" -ForegroundColor Cyan
			Copy-Item -LiteralPath $SourcePath -Destination $Staging -Force -ErrorAction Stop
		}
	} catch {
		Write-Host "Could not get Invoke-StartService.ps1: $($_.Exception.Message)" -ForegroundColor Red
		Remove-Item -LiteralPath $Staging -Force -ErrorAction SilentlyContinue
		return
	}

	# Check the copy in the protected folder, not the source, so it cannot change after the check
	$Signature = Get-AuthenticodeSignature -LiteralPath $Staging -ErrorAction SilentlyContinue
	$SigStatus = if ($Signature) { $Signature.Status } else { 'NotEvaluated' }
	$SigSubject = if ($Signature -and $Signature.SignerCertificate) { $Signature.SignerCertificate.Subject } else { '<unsigned>' }
	$SigMessage = if ($Signature) { $Signature.StatusMessage } else { 'Get-AuthenticodeSignature returned nothing.' }
	if (($SigStatus -eq 'Valid') -and ($SigSubject -like "*$ExpectedSigner*")) {
		Write-Host " [OK] Signed by $ExpectedSigner" -ForegroundColor Green
	} elseif ($AllowUnsigned) {
		Write-Host " [WARN] Signature check failed ($SigStatus, $SigSubject). Continuing because -AllowUnsigned was used." -ForegroundColor Yellow
		Write-Host "        $SigMessage" -ForegroundColor Yellow
	} else {
		Write-Host " [ABORT] Invoke-StartService.ps1 is not validly signed by $ExpectedSigner ($SigStatus, $SigSubject)." -ForegroundColor Red
		Write-Host "         $SigMessage" -ForegroundColor Red
		Write-Host "         Use -AllowUnsigned only if you have verified the file another way." -ForegroundColor Red
		Remove-Item -LiteralPath $Staging -Force -ErrorAction SilentlyContinue
		return
	}

	try {
		Move-Item -LiteralPath $Staging -Destination $ScriptFile -Force -ErrorAction Stop
	} catch {
		Write-Host "Could not install $ScriptFile : $($_.Exception.Message)" -ForegroundColor Red
		Remove-Item -LiteralPath $Staging -Force -ErrorAction SilentlyContinue
		return
	}
	#endregion

	#region Build the task
	function ConvertTo-QuotedList {
		param ([string[]]$Items)
		($Items | ForEach-Object { "'" + ($_ -replace "'", "''") + "'" }) -join ','
	}
	$ScriptArgs = "-LogPath $(ConvertTo-QuotedList $LogFile) -WriteEventLog -TimeoutSeconds $TimeoutSeconds"
	if ($ExcludeService) { $ScriptArgs += " -ExcludeService $(ConvertTo-QuotedList $ExcludeService)" }
	if ($PSBoundParameters.ContainsKey('PriorityService')) {
		if ($PriorityService) {
			$ScriptArgs += " -PriorityService $(ConvertTo-QuotedList $PriorityService)"
		} else {
			$ScriptArgs += " -PriorityService @()"
		}
	}
	$Command = "& $(ConvertTo-QuotedList $ScriptFile) $ScriptArgs; exit `$LASTEXITCODE"
	$Encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($Command))
	$Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $Encoded"

	$Description = "MauleTech: starts automatic services that failed to start at boot. Runs $BootDelayMinutes minutes after boot, then every $IntervalMinutes minutes. " +
		"Command: $Command  Log: $LogFile  Created by Set-AutoServiceStartTask; remove with Set-AutoServiceStartTask -Remove."
	$Esc = { param($Text) [System.Security.SecurityElement]::Escape($Text) }

	# Task XML: a boot trigger with a delay, repeating with no end (no Duration element) until the
	# next reboot. Element order in the trigger follows the Task Scheduler schema.
	$TaskXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>MauleTech</Author>
    <Description>$(& $Esc $Description)</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Repetition>
        <Interval>PT$($IntervalMinutes)M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <Delay>PT$($BootDelayMinutes)M</Delay>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$(& $Esc $PowerShellExe)</Command>
      <Arguments>$(& $Esc $Arguments)</Arguments>
    </Exec>
  </Actions>
</Task>
"@
	#endregion

	#region Register
	try {
		Register-ScheduledTask -TaskName $TaskName -Xml $TaskXml -Force -ErrorAction Stop | Out-Null
	} catch {
		Write-Host "Failed to register scheduled task '$TaskName': $($_.Exception.Message)" -ForegroundColor Red
		return
	}

	Write-Host "Scheduled task '$TaskName' created." -ForegroundColor Green
	Write-Host "  Runs:       $BootDelayMinutes minutes after boot, then every $IntervalMinutes minutes, as SYSTEM" -ForegroundColor Cyan
	Write-Host "  Script:     $ScriptFile" -ForegroundColor Cyan
	Write-Host "  Log:        $LogFile" -ForegroundColor Cyan
	Write-Host "  Event log:  Application, source 'MauleTech-StartService' (1000 started, 1001 failed)" -ForegroundColor Cyan
	if ($ExcludeService) { Write-Host "  Excluding:  $($ExcludeService -join ', ')" -ForegroundColor Cyan }
	Write-Host "  Preview:    & '$ScriptFile' -WhatIf -Verbose" -ForegroundColor Cyan
	Write-Host "  Remove:     Set-AutoServiceStartTask -Remove" -ForegroundColor Cyan

	if ($RunNow) {
		try {
			Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
			Write-Host "Task started. Results will appear in the log within a minute or two." -ForegroundColor Green
		} catch {
			Write-Host "Could not start the task: $($_.Exception.Message)" -ForegroundColor Red
		}
	}
	#endregion
}

function Set-ChocolateySources {
    # Check if Chocolatey is installed
    if (-not (Get-Command choco.exe -ErrorAction SilentlyContinue)) {
        Write-Warning "Chocolatey is not installed"
        return
    }
    
    # Define desired sources
    $desiredSources = @(
        @{
            Name     = 'chocolatey'
            Source   = 'https://community.chocolatey.org/api/v2/'
            Priority = 100
            Disabled = $false
        }
        @{
            Name     = 'MauleCache'
            Source   = 'https://cache.mauletech.com/nuget/choco/'
            Priority = 0
            Disabled = $false
        }
    )
    
    Write-Host "Setting Chocolatey sources to desired state..." -ForegroundColor Cyan
    
    # Get current sources
    $currentSources = choco source list --limit-output | ForEach-Object {
        $parts = $_ -split '\|'
        
        # Try to find priority - it should be a numeric value
        $priority = 0
        for ($i = 0; $i -lt $parts.Count; $i++) {
            if ($parts[$i] -match '^\d+$') {
                $priority = [int]$parts[$i]
                break
            }
        }
        
        [PSCustomObject]@{
            Name     = $parts[0]
            Source   = $parts[1]
            Disabled = $parts[2] -eq 'True'
            Priority = $priority
        }
    }
    
    # Remove sources not in desired state
    $currentSources | Where-Object { $_.Name -notin $desiredSources.Name } | ForEach-Object {
        Write-Host "  Removing source: $($_.Name)" -ForegroundColor Yellow
        choco source remove --name="$($_.Name)" | Out-Null
    }
    
    # Add or update desired sources
    foreach ($desired in $desiredSources) {
        $existing = $currentSources | Where-Object Name -eq $desired.Name
        
        if ($existing) {
            # Check if update needed
            if ($existing.Source -ne $desired.Source -or 
                $existing.Disabled -ne $desired.Disabled -or 
                $existing.Priority -ne $desired.Priority) {
                
                Write-Host "  Updating source: $($desired.Name)" -ForegroundColor Yellow
                choco source remove --name="$($desired.Name)" | Out-Null
                choco source add --name="$($desired.Name)" --source="$($desired.Source)" --priority=$($desired.Priority) | Out-Null
                
                if ($desired.Disabled) {
                    choco source disable --name="$($desired.Name)" | Out-Null
                } else {
                    choco source enable --name="$($desired.Name)" | Out-Null
                }
            } else {
                Write-Host "  Source already configured: $($desired.Name)" -ForegroundColor Green
            }
        } else {
            # Add new source
            Write-Host "  Adding source: $($desired.Name)" -ForegroundColor Green
            choco source add --name="$($desired.Name)" --source="$($desired.Source)" --priority=$($desired.Priority) | Out-Null
            
            if ($desired.Disabled) {
                choco source disable --name="$($desired.Name)" | Out-Null
            }
        }
    }
    
    Write-Host "`nCurrent Chocolatey sources:" -ForegroundColor Cyan
    choco source list
}

function Set-ClaudeCodeAutoUpdate {
	<#
	.SYNOPSIS
		Turns Claude Code's built-in background auto-updater off or on for every user.
	.DESCRIPTION
		Sets DISABLE_AUTOUPDATER in the "env" block of the machine-wide managed settings file,
		C:\Program Files\ClaudeCode\managed-settings.json. Managed settings take priority over
		user and project settings.

		Install-ClaudeCode turns the updater off because the system-wide copy in
		$ITFolder\ClaudeCode is updated with Update-ClaudeCode. Left on, the built-in updater
		downloads new versions into each user's own profile instead, so per-user copies build
		up while the system-wide copy falls behind.

		DISABLE_AUTOUPDATER only stops the background check. "claude update" and
		"claude install" still work, and Install-ClaudeCode relies on that, so this function
		does not use DISABLE_UPDATES, which would block them.

		Other settings already in the file are kept. If the file exists but is not valid JSON
		it is left untouched, because Claude Code refuses to start with an unreadable managed
		settings file and the cause should be fixed by hand.
	.PARAMETER State
		Disabled adds DISABLE_AUTOUPDATER=1. Enabled removes it, and deletes the file (and the
		folder, if empty) when nothing else is left in it.
	.EXAMPLE
		Set-ClaudeCodeAutoUpdate -State Disabled
	.EXAMPLE
		Set-ClaudeCodeAutoUpdate -State Enabled
	.NOTES
		Requires: Administrator privileges.
		Reference: https://code.claude.com/docs/en/setup#disable-auto-updates
		Reference: https://code.claude.com/docs/en/managed-settings
	.OUTPUTS
		System.Boolean. $true if the setting is now in the requested state.
	#>
	[CmdletBinding(SupportsShouldProcess = $true)]
	[OutputType([bool])]
	param(
		[Parameter(Mandatory = $true)]
		[ValidateSet('Enabled', 'Disabled')]
		[string]$State
	)

	if (-not (Test-IsAdmin)) {
		Write-Host "[!] Administrator privileges required to change Claude Code managed settings." -ForegroundColor Red
		return $false
	}

	$Paths = Get-ClaudeCodePath
	$File = $Paths.ManagedSettingsFile

	# Load the existing file so other settings are kept
	$Settings = $null
	if (Test-Path -LiteralPath $File) {
		try {
			$Settings = Get-Content -LiteralPath $File -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
		} catch {
			$Settings = $null
		}
		if ($Settings -isnot [System.Management.Automation.PSCustomObject]) {
			Write-Host "[!] $File is not a valid JSON object. Left untouched; fix it by hand." -ForegroundColor Red
			return $false
		}
	}

	$Changed = $false
	if ($State -eq 'Disabled') {
		if ($null -eq $Settings) { $Settings = New-Object PSObject }
		$EnvBlock = $Settings.env
		if ($EnvBlock -isnot [System.Management.Automation.PSCustomObject]) {
			$EnvBlock = New-Object PSObject
			$Settings | Add-Member -NotePropertyName 'env' -NotePropertyValue $EnvBlock -Force
		}
		if ([string]$EnvBlock.DISABLE_AUTOUPDATER -ne '1') {
			$EnvBlock | Add-Member -NotePropertyName 'DISABLE_AUTOUPDATER' -NotePropertyValue '1' -Force
			$Changed = $true
		}
	} elseif ($null -ne $Settings) {
		$EnvBlock = $Settings.env
		if ($EnvBlock -is [System.Management.Automation.PSCustomObject] -and $EnvBlock.PSObject.Properties['DISABLE_AUTOUPDATER']) {
			$EnvBlock.PSObject.Properties.Remove('DISABLE_AUTOUPDATER')
			if (@($EnvBlock.PSObject.Properties).Count -eq 0) { $Settings.PSObject.Properties.Remove('env') }
			$Changed = $true
		}
	}

	if (-not $Changed) {
		Write-Verbose "DISABLE_AUTOUPDATER is already in the requested state ($State)."
		return $true
	}

	if (-not $PSCmdlet.ShouldProcess($File, "Set the Claude Code auto-updater to $State")) { return $false }

	try {
		if (@($Settings.PSObject.Properties).Count -eq 0) {
			# Nothing else in the file: remove it, and the folder if it is now empty
			Remove-Item -LiteralPath $File -Force -ErrorAction Stop
			if ((Test-Path -LiteralPath $Paths.ManagedSettingsDir) -and -not (Get-ChildItem -LiteralPath $Paths.ManagedSettingsDir -Force)) {
				Remove-Item -LiteralPath $Paths.ManagedSettingsDir -Force -ErrorAction SilentlyContinue
			}
		} else {
			if (-not (Test-Path -LiteralPath $Paths.ManagedSettingsDir)) {
				New-Item -ItemType Directory -Path $Paths.ManagedSettingsDir -Force -ErrorAction Stop | Out-Null
			}
			# UTF-8 without a BOM
			$Json = $Settings | ConvertTo-Json -Depth 20
			[System.IO.File]::WriteAllText($File, $Json, (New-Object System.Text.UTF8Encoding($false)))
		}
	} catch {
		Write-Host "[!] Could not update $($File): $_" -ForegroundColor Red
		return $false
	}

	Write-Verbose "Claude Code auto-updater set to $State in $File."
	return $true
}

function Set-ComputerLanguage {
	param (
		[string]$Language = "en-US"
	)
	$LanguageUpdated = $False
	# Check if the OS language is not set to the specified language
	$osLanguage = Get-SystemPreferredUILanguage
	if ($osLanguage -ne $Language) {
		Write-Host "OS language is currently set to $osLanguage. Changing to $Language..."
		Install-Language -Language $Language -CopyToSettings
		Set-SystemPreferredUILanguage -Language $Language
		$LanguageUpdated = $True
	}

	# Check if the keyboard layout is not set to the specified language
	$keyboardLayout = Get-WinUserLanguageList | Where-Object { $_.LanguageTag -ne $Language }
	if ($keyboardLayout) {
		Write-Host "Keyboard layout is currently set to $($keyboardLayout.LanguageTag). Changing to $Language..."
		Set-WinUserLanguageList -LanguageList $Language -Force
		$LanguageUpdated = $True
	}

	$CultureLanguage = (Get-Culture).Name
	if ($CultureLanguage -ne $Language) {
		Write-Host "OS Culture is currently set to $CultureLanguage. Changing to $Language..."
		Set-Culture -CultureInfo $Language
		$LanguageUpdated = $True
	}

	if ((Get-WinSystemLocale).Name -ne $Language){
		Set-WinSystemLocale -SystemLocale $Language
		$LanguageUpdated = $True
	}

	function Get-GeoIdLanguageMapping {
		$cultures = [System.Globalization.CultureInfo]::GetCultures([System.Globalization.CultureTypes]::AllCultures)
		$geoIdLanguageMapping = @()

		foreach ($culture in $cultures) {
			try {
				$region = [System.Globalization.RegionInfo]$culture.Name
				$geoIdLanguageMapping += [PSCustomObject]@{
					GeoId        = $region.GeoId
					LanguageCode = $culture.Name
					DisplayName  = $region.DisplayName
				}
			} catch {
				# Ignore cultures that do not have a corresponding RegionInfo
			}
		}

		return $geoIdLanguageMapping | Sort-Object GeoId | Select-Object GeoId, LanguageCode, DisplayName
	}
	$NewLanguageGeoId = (Get-GeoIdLanguageMapping | ?{$_.LanguageCode -eq $Language}).GeoId
	If (-not ((Get-WinHomeLocation).GeoId -match $NewLanguageGeoId)) {
		Set-WinHomeLocation -GeoId $NewLanguageGeoId
		$LanguageUpdated = $True
	}

	If ($LanguageUpdated) {
		# Inform the user that changes have been made
		Set-WinUILanguageOverride -Language $Language
		Write-Host "Language and keyboard layout have been updated to $Language. A reboot is required to take effect."
	} Else {
		# Inform the user that changes have been made
		Write-Host "Language and keyboard layout are already set to $Language. No further action is required."
	}
}

Function Set-DailyReboot {
<#
    .SYNOPSIS
        Creates a scheduled task to restart the computer daily at a specified time.
        Suspends BitLocker if enabled before reboot to prevent recovery prompts.
    
    .PARAMETER Time
        The time of day to perform the restart. Defaults to 3am.
    
    .EXAMPLE
        Set-DailyReboot
        Creates a daily restart task for 3am.
    
    .EXAMPLE
        Set-DailyReboot -Time "2am"
        Creates a daily restart task for 2am.
#>
    [CmdletBinding()]
    param (
        [Parameter()]
        [DateTime]$Time = "3:00 AM"
    )
    
    Write-Host "Schedule Daily Restart"
    
    # Create the resume BitLocker script
    $ResumeScript = @'
Start-Sleep -Seconds 30
$Volume = Get-BitLockerVolume -MountPoint C:
if ($Volume.ProtectionStatus -eq 'Off') {
    Resume-BitLocker -MountPoint C:
    New-Item -Path 'HKLM:\SOFTWARE\MauleTech' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\MauleTech' -Name 'BitLockerResumedDate' -Value (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') -Force
}
'@
    
    # Save the resume script to a known location
    $ScriptPath = "$env:ProgramData\MauleTech\ResumeBitLocker.ps1"
    New-Item -Path "$env:ProgramData\MauleTech" -ItemType Directory -Force | Out-Null
    $ResumeScript | Out-File -FilePath $ScriptPath -Encoding ASCII -Force
    
    # Build the main command
    $Command = "if ((Get-BitLockerVolume -MountPoint C:).ProtectionStatus -eq 'On') { Suspend-BitLocker -MountPoint C: -RebootCount 5; New-Item -Path 'HKLM:\SOFTWARE\MauleTech' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\SOFTWARE\MauleTech' -Name 'BitLockerSuspendedDate' -Value (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') -Force; Set-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce' -Name 'ResumeBitLocker' -Value 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File $ScriptPath' -Force }; Restart-Computer -Force"
    
    # Create the scheduled task action using PowerShell
    $Action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -Command `"$Command`""
    
    # Create the trigger with specified time
    $Trigger = New-ScheduledTaskTrigger -Daily -At $Time
    
    # Configure to run only when idle
    $Idle = New-ScheduledTaskSettingsSet -RunOnlyIfIdle -IdleDuration 00:30:00 -IdleWaitTimeout 02:00:00
    
    $User = "NT AUTHORITY\SYSTEM"
    
    Register-ScheduledTask -Action $Action -Trigger $Trigger -User $User -Settings $Idle -TaskName "Daily Restart" -Description "Daily restart with BitLocker suspension" -Force | Out-Null
    
    # Get the actual next run time from the task
    $NextRun = (Get-ScheduledTaskInfo -TaskName "Daily Restart").NextRunTime
    
    if ($NextRun) {
        Write-Host "The next scheduled 'Daily Restart' task will happen at $NextRun"
    } else {
        Write-Host "Daily Restart task created, but next run time could not be determined."
    }
}

Function Set-DailyRebootDelay {
<#
	.SYNOPSIS
		Delays the "Daily Restart" scheduled task by the specified numer of days
	.PARAMETER Days
		The number of days to delay the reboot
	.EXAMPLE
		'Set-DailyRebootDelay -Days 80' will delay nightly reboots for 80 days!
#>
	param
	(
		[Parameter(Mandatory=$true)]
		[Int32]$Days
	)
	$DailyRebootTask = Get-ScheduledTask -TaskName "Daily Restart" -ErrorAction SilentlyContinue
	If (! $DailyRebootTask) {
		Set-DailyReboot
	}
	$DelayedStart = (Get-Date).AddDays($Days).ToString('yyyy-MM-dd') + "T03:00:00-06:00"
	$Trigger = New-ScheduledTaskTrigger -Daily -At 3am
	$Trigger.StartBoundary = $DelayedStart
	$DailyRebootTask.Triggers = $Trigger
	$DailyRebootTask | Set-ScheduledTask | Out-Null
	$NewDate = (Get-ScheduledTask -TaskName "Daily Restart").Triggers.StartBoundary.subString(0,16)
	Write-Host "The next scheduled 'Daily Restart' task will happen at $([Datetime]::ParseExact($NewDate, 'yyyy-MM-ddTHH:mm', $null))"
}

Function Set-DnsMadeEasyDDNS {
	[CmdletBinding(DefaultParameterSetName = 'Direct')]
	param
	(
		[Parameter(Mandatory=$True,
			ParameterSetName = 'ToFile')]
		[System.IO.FileInfo]$ToFile,

		[Parameter(Mandatory=$True,
			ParameterSetName = 'FromFile')]
		[System.IO.FileInfo]$FromFile,

		[Parameter(Mandatory=$True,
			ParameterSetName = 'Direct')]
		[Parameter(Mandatory=$True,
			ParameterSetName = 'ToFile')]
		[string]$Username,

		[Parameter(Mandatory=$True,
			ParameterSetName = 'Direct')]
		[Parameter(Mandatory=$True,
			ParameterSetName = 'ToFile')]
		[string]$Password,

		[Parameter(Mandatory=$True,
			ParameterSetName = 'Direct')]
		[Parameter(Mandatory=$True,
			ParameterSetName = 'ToFile')]
		[string]$RecordID,

		[Parameter(Mandatory=$False,
			ParameterSetName = 'Direct')]
		[Parameter(Mandatory=$False,
			ParameterSetName = 'FromFile')]
		[string]$IPAddress
	)

	<#
	.DESCRIPTION
		This command updates a DnsMadeEasy Dynamic DNS entry. For easy re-use, all settings including the password can also be stored in an encrypted file and be reused.
	.EXAMPLE
		Set-DnsMadeEasyDDNS -Username "myuser" -Password "kee89" -RecordID "2348"
			Uses credentials to update a dns record with the detected public IP.
	.EXAMPLE
		Set-DnsMadeEasyDDNS -Username "myuser" -Password "kee89" -RecordID "2348" -IPAddress "127.0.0.1"
			Uses credentials to update a dns record with a predetermined key.
	.EXAMPLE
		Set-DnsMadeEasyDDNS -ToFile "$ITFolder\Scripts\DnsMadeEasyDDNS-4411mont.beyond-health.txt" -Username "myuser" -Password "kee89" -RecordID "2348"
			Stores all fo the needed settings in an encrypted file.
	.EXAMPLE
		Set-DnsMadeEasyDDNS -FromFile "$ITFolder\Scripts\DnsMadeEasyDDNS-4411mont.beyond-health.txt"
			Retrieves all needed settings from an encrypted file.
	.LINK
		Documentation: https://dnsmadeeasy.com/technology/dynamic-dns

#>

	If ($FromFile) {
		$encryptedstring = Get-Content -Path $FromFile
		$securestring = $encryptedstring | ConvertTo-SecureString
		$Marshal = [System.Runtime.InteropServices.Marshal]
		$Bstr = $Marshal::SecureStringToBSTR($securestring)
		$string = $Marshal::PtrToStringAuto($Bstr)
		$FinalUrl = $string
		$Marshal::ZeroFreeBSTR($Bstr)
	} Else {
		$BaseUrl = "https://cp.dnsmadeeasy.com/servlet/updateip?"
		$FinalUrl = $Baseurl + `
		"Username=" + $Username + `
		"&password=" + $Password + `
		"&id=" + $RecordID
		If ($ToFile) {
			$securestring = $FinalUrl | ConvertTo-SecureString -AsPlainText -Force
			$encryptedstring = $securestring | ConvertFrom-SecureString
			$encryptedstring | Set-Content -Path $ToFile -Force
		}
	}

	If (-not $ToFile) {
		If (-Not $IPAddress) {
			$IPAddress = (Invoke-WebRequest -Uri https://myip.dnsmadeeasy.com/ -UseBasicParsing).Content
		}
		$FinalUrl = $FinalUrl + "&ip=" + $IpAddress

		Write-Host $FinalUrl
		(Invoke-WebRequest -Uri $FinalUrl -UseBasicParsing).Content
	}
}

Function Set-MountainTime {
	Write-Host "Setting local time zone to Mountain Time"
	Set-TimeZone -Name "Mountain Standard Time"
	net start W32Time
	W32tm /resync /force
}

Function Set-NumLock {
	Write-Host "Setting Numlock on keyboard as default"
	Set-ItemProperty -Path 'Registry::HKU\.DEFAULT\Control Panel\Keyboard' -Name "InitialKeyboardIndicators" -Value "2" -Force -PassThru
}

Function Set-PsSpeak {
	param (
			[string]$Text,
			[ValidateSet("Male", "Female")]
			[string]$Gender = "Male",
			[ValidateRange(1, 100)]
			[int]$Volume = 100
		)
	
		Add-Type -AssemblyName System.Speech
		$SpeechSynthesizer = New-Object -TypeName System.Speech.Synthesis.SpeechSynthesizer
	
		If ($SpeechSynthesizer.Voice.Gender -ne $Gender) {
			$VoiceToInstall = (($SpeechSynthesizer.GetInstalledVoices()).VoiceInfo | Where-Object -Property Gender -eq $Gender)[0].Name
			$SpeechSynthesizer.SelectVoice($VoiceToInstall)
		}
		
		If ($SpeechSynthesizer.Volume -ne $Volume) {
			$SpeechSynthesizer.Volume = $Volume
		}
		if (-not ([System.Management.Automation.PSTypeName]'Audio').Type) {
			Add-Type -TypeDefinition @'
			using System.Runtime.InteropServices;
			[Guid("5CDF2C82-841E-4546-9722-0CF74078229A"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
			interface IAudioEndpointVolume {
				// f(), g(), ... are unused COM method slots. Define these if you care
				int f(); int g(); int h(); int i();
				int SetMasterVolumeLevelScalar(float fLevel, System.Guid pguidEventContext);
				int j();
				int GetMasterVolumeLevelScalar(out float pfLevel);
				int k(); int l(); int m(); int n();
				int SetMute([MarshalAs(UnmanagedType.Bool)] bool bMute, System.Guid pguidEventContext);
				int GetMute(out bool pbMute);
			}
			[Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
			interface IMMDevice {
				int Activate(ref System.Guid id, int clsCtx, int activationParams, out IAudioEndpointVolume aev);
			}
			[Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
			interface IMMDeviceEnumerator {
				int f(); // Unused
				int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice endpoint);
			}
			[ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")] class MMDeviceEnumeratorComObject { }
		
			public class Audio {
				static IAudioEndpointVolume Vol() {
					var enumerator = new MMDeviceEnumeratorComObject() as IMMDeviceEnumerator;
					IMMDevice dev = null;
					Marshal.ThrowExceptionForHR(enumerator.GetDefaultAudioEndpoint(/*eRender*/ 0, /*eMultimedia*/ 1, out dev));
					IAudioEndpointVolume epv = null;
					var epvid = typeof(IAudioEndpointVolume).GUID;
					Marshal.ThrowExceptionForHR(dev.Activate(ref epvid, /*CLSCTX_ALL*/ 23, 0, out epv));
					return epv;
				}
				public static float Volume {
					get {float v = -1; Marshal.ThrowExceptionForHR(Vol().GetMasterVolumeLevelScalar(out v)); return v;}
					set {Marshal.ThrowExceptionForHR(Vol().SetMasterVolumeLevelScalar(value, System.Guid.Empty));}
				}
				public static bool Mute {
					get { bool mute; Marshal.ThrowExceptionForHR(Vol().GetMute(out mute)); return mute; }
					set { Marshal.ThrowExceptionForHR(Vol().SetMute(value, System.Guid.Empty)); }
				}
			}
'@
		}
	 If ([Audio]::Volume -lt .5) {[Audio]::Volume = 0.5}
	 If ([Audio]::Mute -eq $True) {[Audio]::Mute = $False}
		
		$SpeechSynthesizer.SpeakAsync($Text)
}

Function Set-RunOnceScript {
	param
	(
		[string]$Label,
		[string]$Script
	)

	$RunOnceValue = 'PowerShell.exe -ExecutionPolicy Bypass -File "' + $Script + '"'
	Write-Host "Install After Reboot"
	Set-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce' -Name $Label -Value $RunOnceValue
}

Function Set-ServerRebootScriptPassword {
	If ($(whoami) -match 'system') {
	$User = Get-Content -Path $ITFolder\scripts\server_reboot_user.txt
	Write-Host "Enter the current password for the user $User"
	$Password = Read-Host -AsSecureString
	$Password | ConvertFrom-SecureString | Out-File "$ITFolder\Scripts\Server_Reboot_Cred.txt"
	} Else {
		Write-Error "You must run this command as the system user via ConnectWise Backstage or PSExec.exe."
	}
}

Function Set-WeeklyReboot {
<#
    .SYNOPSIS
        Creates a scheduled task to restart the computer weekly at a specified time and day.
        Suspends BitLocker if enabled before reboot to prevent recovery prompts.
    
    .PARAMETER Time
        The time of day to perform the restart. Defaults to 3am.
    
    .PARAMETER Day
        The day of the week to perform the restart. Defaults to Sunday.
    
    .EXAMPLE
        Set-WeeklyReboot
        Creates a weekly restart task for Sunday at 3am.
    
    .EXAMPLE
        Set-WeeklyReboot -Time "2am" -Day Monday
        Creates a weekly restart task for Monday at 2am.
#>
    [CmdletBinding()]
    param (
        [Parameter()]
        [DateTime]$Time = "3:00 AM",
        
        [Parameter()]
        [ValidateSet('Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday')]
        [string]$Day = 'Sunday'
    )
    
    Write-Host "Schedule Weekly Restart"
    
    # Create the resume BitLocker script
    $ResumeScript = @'
Start-Sleep -Seconds 30
$Volume = Get-BitLockerVolume -MountPoint C:
if ($Volume.ProtectionStatus -eq 'Off') {
    Resume-BitLocker -MountPoint C:
    New-Item -Path 'HKLM:\SOFTWARE\MauleTech' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\MauleTech' -Name 'BitLockerResumedDate' -Value (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') -Force
}
'@
    
    # Save the resume script to a known location
    $ScriptPath = "$env:ProgramData\MauleTech\ResumeBitLocker.ps1"
    New-Item -Path "$env:ProgramData\MauleTech" -ItemType Directory -Force | Out-Null
    $ResumeScript | Out-File -FilePath $ScriptPath -Encoding ASCII -Force
    
    # Build the main command
    $Command = "if ((Get-BitLockerVolume -MountPoint C:).ProtectionStatus -eq 'On') { Suspend-BitLocker -MountPoint C: -RebootCount 5; New-Item -Path 'HKLM:\SOFTWARE\MauleTech' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\SOFTWARE\MauleTech' -Name 'BitLockerSuspendedDate' -Value (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') -Force; Set-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce' -Name 'ResumeBitLocker' -Value 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File $ScriptPath' -Force }; Restart-Computer -Force"
    
    # Create the scheduled task action using PowerShell
    $Action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -Command `"$Command`""
    
    # Create the trigger with specified day and time
    $Trigger = New-ScheduledTaskTrigger -Weekly -WeeksInterval 1 -DaysOfWeek $Day -At $Time
    
    # Configure to run only when idle
    $Idle = New-ScheduledTaskSettingsSet -RunOnlyIfIdle -IdleDuration 00:30:00 -IdleWaitTimeout 02:00:00
    
    $User = "NT AUTHORITY\SYSTEM"
    
    Register-ScheduledTask -Action $Action -Trigger $Trigger -User $User -Settings $Idle -TaskName "Weekly Restart" -Description "Weekly restart with BitLocker suspension" -Force | Out-Null
    
    # Get the actual next run time from the task
    $NextRun = (Get-ScheduledTaskInfo -TaskName "Weekly Restart").NextRunTime
    
    if ($NextRun) {
        Write-Host "The next scheduled 'Weekly Restart' task will happen at $NextRun"
    } else {
        Write-Host "Weekly Restart task created, but next run time could not be determined."
    }
}

Function Set-RDPSignature {
	<#
	.SYNOPSIS
		Signs one or more .rdp files using the code-signing certificate from Azure Key Vault.
	.DESCRIPTION
		Retrieves the Maule Technologies code-signing certificate from Azure Key Vault and uses
		rdpsign.exe to apply a digital signature to each specified .rdp file. Signed RDP files
		suppress the "Unknown Publisher" security warning when clients launch remote desktop
		connections.

		Supports two config modes:
		  -VaultConfigPath: Load vault credentials from a local JSON file (for testing).
		  -SigningPassword: Download and decrypt vault credentials from BinCache (production).
	.PARAMETER Path
		One or more paths to .rdp files to sign.
	.PARAMETER VaultConfigPath
		Path to a local JSON file containing vault credentials. Used for testing before the
		encrypted config file is uploaded to BinCache. Mutually exclusive with -SigningPassword.
	.PARAMETER SigningPassword
		Password to decrypt the vault config from BinCache. Mutually exclusive with -VaultConfigPath.
	.PARAMETER VaultConfigUrl
		URL of the encrypted vault config in BinCache. Defaults to the VConfig.enc URL.
		Only used with -SigningPassword.
	.EXAMPLE
		Set-RDPSignature -Path "C:\Users\Public\Desktop\Server.rdp" -VaultConfigPath "C:\iT\GitHub\PWSH\VaultConfig.json"

		Signs a single RDP file using a local vault config JSON for testing.
	.EXAMPLE
		Set-RDPSignature -Path "C:\Users\Public\Desktop\Server.rdp" -SigningPassword "mypassword"

		Signs a single RDP file using the encrypted vault config from BinCache.
	.EXAMPLE
		Set-RDPSignature -Path @("C:\server1.rdp","C:\server2.rdp") -SigningPassword "mypassword"

		Signs multiple RDP files in one call using the production encrypted vault config.
	#>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory=$true)]
		[string[]]$Path,
		[Parameter()]
		[string]$VaultConfigPath,
		[Parameter()]
		[string]$SigningPassword,
		[Parameter()]
		[string]$VaultConfigUrl = "https://raw.githubusercontent.com/MauleTech/BinCache/refs/heads/main/Utilities/M365/VConfig.enc"
	)

	if ([string]::IsNullOrEmpty($VaultConfigPath) -and [string]::IsNullOrEmpty($SigningPassword)) {
		Write-Error "Provide either -VaultConfigPath (local JSON file) or -SigningPassword (BinCache encrypted config)."
		return
	}
	if (-not [string]::IsNullOrEmpty($VaultConfigPath) -and -not [string]::IsNullOrEmpty($SigningPassword)) {
		Write-Error "Provide only one of -VaultConfigPath or -SigningPassword, not both."
		return
	}

	$rdpSignPath = "$env:SystemRoot\System32\rdpsign.exe"
	if (-not (Test-Path $rdpSignPath)) {
		Write-Error "rdpsign.exe not found at $rdpSignPath. Ensure Remote Desktop services are installed."
		return
	}

	$validPaths = $Path | Where-Object {
		if (-not (Test-Path $_)) {
			Write-Warning "File not found, skipping: $_"
			$false
		} elseif ([System.IO.Path]::GetExtension($_).ToLower() -ne '.rdp') {
			Write-Warning "Not an .rdp file, skipping: $_"
			$false
		} else {
			$true
		}
	}

	if (-not $validPaths) {
		Write-Error "No valid .rdp files to sign."
		return
	}

	try {
		if (-not [string]::IsNullOrEmpty($VaultConfigPath)) {
			Write-Host "Loading vault config from local file..." -ForegroundColor Cyan
			$configJson = Get-Content -Path $VaultConfigPath -Raw -ErrorAction Stop
		} else {
			Write-Host "Downloading and decrypting vault config from BinCache..." -ForegroundColor Cyan
			$configJson = Get-DecryptedConfig -Url $VaultConfigUrl -Password $SigningPassword
		}
		$config = $configJson | ConvertFrom-Json
	} catch {
		Write-Error "Failed to load vault config: $_"
		return
	}

	foreach ($field in @('VaultName','CertName','TenantId','ClientId','ClientSecret')) {
		if ([string]::IsNullOrEmpty($config.$field)) {
			Write-Error "Vault config is missing required field: $field"
			return
		}
	}

	$vaultName    = $config.VaultName
	$certName     = $config.CertName
	$tenantId     = $config.TenantId
	$clientId     = $config.ClientId
	$clientSecret = $config.ClientSecret

	$certThumbprint = $null
	$tempPfx        = $null

	try {
		# Authenticate via OAuth 2.0 client credentials - no Az module dependency
		Write-Host "Authenticating to Azure AD..." -ForegroundColor Cyan
		$tokenUri  = "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token"
		$tokenBody = @{
			grant_type    = "client_credentials"
			client_id     = $clientId
			client_secret = $clientSecret
			scope         = "https://vault.azure.net/.default"
		}
		$tokenResponse = Invoke-RestMethod -Method POST -Uri $tokenUri -Body $tokenBody `
			-ContentType "application/x-www-form-urlencoded" -ErrorAction Stop
		$accessToken = $tokenResponse.access_token
		Write-Host "  Authenticated as service principal ($clientId)." -ForegroundColor Green

		# Get certificate metadata - the 'sid' field is the secret URI containing the PFX
		Write-Host "Retrieving certificate '$certName' from vault '$vaultName'..." -ForegroundColor Cyan
		$kvHeaders = @{ Authorization = "Bearer $accessToken" }
		$certUri   = "https://$vaultName.vault.azure.net/certificates/$certName/?api-version=7.4"
		$certInfo  = Invoke-RestMethod -Uri $certUri -Headers $kvHeaders -Method GET -ErrorAction Stop
		if (-not $certInfo.sid) {
			throw "Certificate '$certName' returned no secret identifier. Verify the certificate name and permissions."
		}
		Write-Host "  Certificate found." -ForegroundColor Gray

		# Download PFX with private key via the secret identifier
		Write-Host "  Downloading PFX..." -ForegroundColor Gray
		$secretUri  = "$($certInfo.sid)?api-version=7.4"
		$secretInfo = Invoke-RestMethod -Uri $secretUri -Headers $kvHeaders -Method GET -ErrorAction Stop
		$base64Value = $secretInfo.value
		Write-Host "  PFX retrieved. ContentType: $($secretInfo.contentType)" -ForegroundColor Gray

		$accessToken = $null

		$pfxBytes    = [Convert]::FromBase64String($base64Value)
		$base64Value = $null
		Write-Host "  PFX size: $($pfxBytes.Length) bytes" -ForegroundColor Gray

		$tempPfx = Join-Path ([System.IO.Path]::GetTempPath()) "rdpsign-$([Guid]::NewGuid().ToString('N')).pfx"
		[System.IO.File]::WriteAllBytes($tempPfx, $pfxBytes)
		[System.Array]::Clear($pfxBytes, 0, $pfxBytes.Length)

		# rdpsign.exe searches Cert:\LocalMachine\My; import there first (requires admin),
		# fall back to CurrentUser\My if elevation is unavailable.
		$emptyPw           = New-Object System.Security.SecureString
		$certStoreLocation = $null
		try {
			$cert              = Import-PfxCertificate -FilePath $tempPfx -CertStoreLocation Cert:\LocalMachine\My `
				-Password $emptyPw -Exportable -ErrorAction Stop
			$certStoreLocation = 'Cert:\LocalMachine\My'
		} catch {
			Write-Host "  LocalMachine store unavailable (requires admin), trying CurrentUser..." -ForegroundColor Yellow
			$cert              = Import-PfxCertificate -FilePath $tempPfx -CertStoreLocation Cert:\CurrentUser\My `
				-Password $emptyPw -Exportable -ErrorAction Stop
			$certStoreLocation = 'Cert:\CurrentUser\My'
		}
		$certThumbprint = $cert.Thumbprint
		Write-Host "  Certificate imported to $certStoreLocation" -ForegroundColor Gray
		Write-Host "  SHA1 thumbprint: $certThumbprint" -ForegroundColor Gray

		if (-not $cert.HasPrivateKey) {
			throw "Certificate lacks a private key. In Key Vault, set 'Exportable Private Key' to YES and create a new certificate version."
		}
		if ($cert.NotAfter -lt (Get-Date)) {
			throw "Certificate expired on $($cert.NotAfter). Renew before signing."
		}

		Write-Host "  Certificate ready: $($cert.Subject)" -ForegroundColor Green

		$signed = 0
		$failed = 0
		foreach ($rdpFile in $validPaths) {
			Write-Host "Signing: $rdpFile" -ForegroundColor Cyan
			& $rdpSignPath /sha256 $certThumbprint $rdpFile
			if ($LASTEXITCODE -eq 0) {
				$fileContent = Get-Content $rdpFile -Raw
				if ($fileContent -match 'signature:s:') {
					Write-Host "  [SIGNED] $(Split-Path $rdpFile -Leaf)" -ForegroundColor Green
				} else {
					Write-Host "  [SIGNED - no signature line found in file]" -ForegroundColor Yellow
				}
				$signed++
			} else {
				Write-Host "  [FAILED] $(Split-Path $rdpFile -Leaf) (rdpsign.exe exit code: $LASTEXITCODE)" -ForegroundColor Red
				$failed++
			}
		}

		if ($failed -gt 0) {
			Write-Host "Signing complete: $signed signed, $failed failed." -ForegroundColor Yellow
		} else {
			Write-Host "Signing complete: $signed file(s) signed successfully." -ForegroundColor Green
		}

	} catch {
		Write-Host "RDP signing failed: $_" -ForegroundColor Red
		Write-Host $_.ScriptStackTrace -ForegroundColor DarkRed
	} finally {
		if ($certThumbprint -and $certStoreLocation) {
			Get-ChildItem "$certStoreLocation\$certThumbprint" -ErrorAction SilentlyContinue | Remove-Item -Force
		}
		if ($tempPfx -and (Test-Path $tempPfx -ErrorAction SilentlyContinue)) {
			Remove-Item $tempPfx -Force -ErrorAction SilentlyContinue
		}
	}
}

# SIG # Begin signature block
# MIIoCgYJKoZIhvcNAQcCoIIn+zCCJ/cCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAOSHyI7KMvgABx
# FgjBfMDR20IkXEh/I6cRj5YCqe8LH6CCIRYwggWNMIIEdaADAgECAhAOmxiO+dAt
# 5+/bUOIIQBhaMA0GCSqGSIb3DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQK
# EwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNV
# BAMTG0RpZ2lDZXJ0IEFzc3VyZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBa
# Fw0zMTExMDkyMzU5NTlaMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2Vy
# dCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lD
# ZXJ0IFRydXN0ZWQgUm9vdCBHNDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoC
# ggIBAL/mkHNo3rvkXUo8MCIwaTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3E
# MB/zG6Q4FutWxpdtHauyefLKEdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKy
# unWZanMylNEQRBAu34LzB4TmdDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsF
# xl7sWxq868nPzaw0QF+xembud8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU1
# 5zHL2pNe3I6PgNq2kZhAkHnDeMe2scS1ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJB
# MtfbBHMqbpEBfCFM1LyuGwN1XXhm2ToxRJozQL8I11pJpMLmqaBn3aQnvKFPObUR
# WBf3JFxGj2T3wWmIdph2PVldQnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6
# nj3cAORFJYm2mkQZK37AlLTSYW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxB
# YKqxYxhElRp2Yn72gLD76GSmM9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5S
# UUd0viastkF13nqsX40/ybzTQRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+x
# q4aLT8LWRV+dIPyhHsXAj6KxfgommfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIB
# NjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTs1+OC0nFdZEzfLmc/57qYrhwP
# TzAfBgNVHSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8EBAMC
# AYYweQYIKwYBBQUHAQEEbTBrMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdp
# Y2VydC5jb20wQwYIKwYBBQUHMAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNv
# bS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0
# aHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENB
# LmNybDARBgNVHSAECjAIMAYGBFUdIAAwDQYJKoZIhvcNAQEMBQADggEBAHCgv0Nc
# Vec4X6CjdBs9thbX979XB72arKGHLOyFXqkauyL4hxppVCLtpIh3bb0aFPQTSnov
# Lbc47/T/gLn4offyct4kvFIDyE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65Zy
# oUi0mcudT6cGAxN3J0TU53/oWajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFW
# juyk1T3osdz9HNj0d1pcVIxv76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPF
# mCLBsln1VWvPJ6tsds5vIy30fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9z
# twGpn1eqXijiuZQwggahMIIEiaADAgECAhAHhD2tAcEVwnTuQacoIkZ5MA0GCSqG
# SIb3DQEBCwUAMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMx
# GTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lDZXJ0IFRy
# dXN0ZWQgUm9vdCBHNDAeFw0yMjA2MjMwMDAwMDBaFw0zMjA2MjIyMzU5NTlaMFox
# CzAJBgNVBAYTAkxWMRkwFwYDVQQKExBFblZlcnMgR3JvdXAgU0lBMTAwLgYDVQQD
# EydHb0dldFNTTCBHNCBDUyBSU0E0MDk2IFNIQTI1NiAyMDIyIENBLTEwggIiMA0G
# CSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQCtHvQHskNmiqJndyWVCqX4FtYp5FfJ
# LO9Sh0BuwXuvBeNYt21xf8h/pLJ/7YzeKcNq9z4zEhecqtD0xhbvSB8ksBAfWBMZ
# O0NLfOT0j7WyNuD7rv+ZFza+mxIQ79s1dCiwUMwGonaoDK7mqZfDpKEExR6UyKBh
# 3aatT73U2Imx/x+fYTmQFq+N8FrLs6Fh6YEGWJTgsxyw1fAChCfgtEcZkdtcgK7q
# uqskHtW6PJ9l5VNJ7T3WXpznsOOxrz3qx0CzWjwK8+3Kv2X6piWvd8YRfAOycSrT
# 4/PM0cHLFc5xs/4m/ek4FCnYSem43doFftBxZBQkHKoPW3Bt6VIrhVIwvO7hrUjh
# chJJZYdSld3bANDviJ5/ToP7ENv97U9MtKFvmC5dzd1p4HxFR0p5wWmYQbW+y3RF
# m0np6H9m57MUMNp0ysmdJjb0f7+dVLX3OEBUb6H+r1LRLZT/xEOTuwOxGg2S4w25
# KGL9SCBUW4nkBljPHeJToU+THt0P8ZQf4B9IFlGxtLK0g3uOAnwSFgKtmNjhkTl8
# caLAQwbgEINCqrhc0b6k2Z8+QwgVAL0nIuzM9ckKP8xtIcWg85L3/l0cTkHQde+j
# KGDG2CdxBHtflLIUtwqD7JA2uCxWlIzRNgwT0kH2en0+QV8KziSGaqO2r06kwboq
# 2/xy4e98CEfSYwIDAQABo4IBWTCCAVUwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNV
# HQ4EFgQUyfwQ71DIy2t/vQhE7zpik+1bXpowHwYDVR0jBBgwFoAU7NfjgtJxXWRM
# 3y5nP+e6mK4cD08wDgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMD
# MHcGCCsGAQUFBwEBBGswaTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNl
# cnQuY29tMEEGCCsGAQUFBzAChjVodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20v
# RGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRw
# Oi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAc
# BgNVHSAEFTATMAcGBWeBDAEDMAgGBmeBDAEEATANBgkqhkiG9w0BAQsFAAOCAgEA
# C9sK17IdmKTCUatEs7+yewhJnJ4tyrLwNEnfl6HrG8Pm7HZ0b+5Jc+GGqJT8kRc7
# mihuVrdsYNHdicueDL9imhtCusI/rUmjwhtflp+XgLkmgLGrmsEho1b+lGiRp7LC
# /10di8SAOilDkHj5Zx142xRvBrrWj9eOdSGHwYubAsEd6CDojwcaVz9pfXMzYO3k
# c0O6PXg1TkcgkYlCUAuDHuk/sZx68W0FVj1P2iMh+VUq9lL1puroAydoeWVUh/+c
# MXeqfgpBqlAW+r8ma5F6yKL0stVQH8vYb1ES0mJSIPyIfkIjC1V0pbZS3p0QWsKa
# afEor8fLfLNfSxntVI/ugut0+6ekluPWRpEXH+JAiNdRjbLbZchCREe3/Xl0Ylwk
# A+eQVJfM0A7XiuFtY/mOpK2AN+E25t5mQYFhpdxZX5LTDKWgDnb+A6QnEt4iNyuk
# cLaJuS8IPgPz0E2ALZLt3Rqs+lXifK/GwnNIWQNbf7FmLDB9ph8i8dvsR1hsjc2K
# PEW4bAsbvLcz8hN1zE1/QbOV92vDGoFjwZOi2koQ+UyEh0e8jDFHAKJeTI+p8EPE
# /mqvojLFAnt31yXIA2tjt0ERtsjkhBNmZY6SEOfnIoOwvyqavLPya1Ut3/2cOFLu
# NQ8Ql6HaZsNQErnnzn+ZEAaUTkPZaeVyoHIkODECLzkwgga0MIIEnKADAgECAhAN
# x6xXBf8hmS5AQyIMOkmGMA0GCSqGSIb3DQEBCwUAMGIxCzAJBgNVBAYTAlVTMRUw
# EwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20x
# ITAfBgNVBAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDAeFw0yNTA1MDcwMDAw
# MDBaFw0zODAxMTQyMzU5NTlaMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTEwggIiMA0GCSqGSIb3DQEBAQUA
# A4ICDwAwggIKAoICAQC0eDHTCphBcr48RsAcrHXbo0ZodLRRF51NrY0NlLWZloMs
# VO1DahGPNRcybEKq+RuwOnPhof6pvF4uGjwjqNjfEvUi6wuim5bap+0lgloM2zX4
# kftn5B1IpYzTqpyFQ/4Bt0mAxAHeHYNnQxqXmRinvuNgxVBdJkf77S2uPoCj7GH8
# BLuxBG5AvftBdsOECS1UkxBvMgEdgkFiDNYiOTx4OtiFcMSkqTtF2hfQz3zQSku2
# Ws3IfDReb6e3mmdglTcaarps0wjUjsZvkgFkriK9tUKJm/s80FiocSk1VYLZlDwF
# t+cVFBURJg6zMUjZa/zbCclF83bRVFLeGkuAhHiGPMvSGmhgaTzVyhYn4p0+8y9o
# HRaQT/aofEnS5xLrfxnGpTXiUOeSLsJygoLPp66bkDX1ZlAeSpQl92QOMeRxykvq
# 6gbylsXQskBBBnGy3tW/AMOMCZIVNSaz7BX8VtYGqLt9MmeOreGPRdtBx3yGOP+r
# x3rKWDEJlIqLXvJWnY0v5ydPpOjL6s36czwzsucuoKs7Yk/ehb//Wx+5kMqIMRvU
# BDx6z1ev+7psNOdgJMoiwOrUG2ZdSoQbU2rMkpLiQ6bGRinZbI4OLu9BMIFm1UUl
# 9VnePs6BaaeEWvjJSjNm2qA+sdFUeEY0qVjPKOWug/G6X5uAiynM7Bu2ayBjUwID
# AQABo4IBXTCCAVkwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU729TSunk
# Bnx6yuKQVvYv1Ensy04wHwYDVR0jBBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4cD08w
# DgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMIMHcGCCsGAQUFBwEB
# BGswaTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEEGCCsG
# AQUFBzAChjVodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVz
# dGVkUm9vdEc0LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRwOi8vY3JsMy5kaWdp
# Y2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAgBgNVHSAEGTAXMAgG
# BmeBDAEEAjALBglghkgBhv1sBwEwDQYJKoZIhvcNAQELBQADggIBABfO+xaAHP4H
# PRF2cTC9vgvItTSmf83Qh8WIGjB/T8ObXAZz8OjuhUxjaaFdleMM0lBryPTQM2qE
# JPe36zwbSI/mS83afsl3YTj+IQhQE7jU/kXjjytJgnn0hvrV6hqWGd3rLAUt6vJy
# 9lMDPjTLxLgXf9r5nWMQwr8Myb9rEVKChHyfpzee5kH0F8HABBgr0UdqirZ7bowe
# 9Vj2AIMD8liyrukZ2iA/wdG2th9y1IsA0QF8dTXqvcnTmpfeQh35k5zOCPmSNq1U
# H410ANVko43+Cdmu4y81hjajV/gxdEkMx1NKU4uHQcKfZxAvBAKqMVuqte69M9J6
# A47OvgRaPs+2ykgcGV00TYr2Lr3ty9qIijanrUR3anzEwlvzZiiyfTPjLbnFRsjs
# Yg39OlV8cipDoq7+qNNjqFzeGxcytL5TTLL4ZaoBdqbhOhZ3ZRDUphPvSRmMThi0
# vw9vODRzW6AxnJll38F0cuJG7uEBYTptMSbhdhGQDpOXgpIUsWTjd6xpR6oaQf/D
# Jbg3s6KCLPAlZ66RzIg9sC+NJpud/v4+7RWsWCiKi9EOLLHfMR2ZyJ/+xhCx9yHb
# xtl5TPau1j/1MIDpMPx0LckTetiSuEtQvLsNz3Qbp7wGWqbIiOWCnb5WqxL3/BAP
# vIXKUjPSxyZsq8WhbaM2tszWkPZPubdcMIIG7TCCBNWgAwIBAgIQCE/cM09+RU7b
# ww+P+ZIYNTANBgkqhkiG9w0BAQsFADBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMO
# RGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGlt
# ZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMB4XDTI2MDgwNTAwMDAw
# MFoXDTM3MTEwNDIzNTk1OVowYzELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lD
# ZXJ0LCBJbmMuMTswOQYDVQQDEzJEaWdpQ2VydCBTSEEyNTYgUlNBNDA5NiBUaW1l
# c3RhbXAgUmVzcG9uZGVyIDIwMjYgMTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCC
# AgoCggIBALZ7pvLJ/s1K+NSbTGWz/TjGMPh8CQ6RucZCLv5anHzWJjF/NWJrFIhy
# 24fcpKXlgRiky4WAawDfU3YP0BMxt9l3Dm5oCG5Z69AqEN1kgHg2epx+l+lZBcmJ
# CcN0ASURML5uFIS80sZsDwO3BSkUxDjLJhBI+qiZP3aixAC/qEGLjsBNlLol9VZ7
# pfGEXiMlneJIC5/YKuizVzNFKZZEeoy/0B8Zm+nzKBgSWG52lCO1w+nCg6XpCtkl
# TJXeIg283hw7TmmsZXR+SMbjbrEOvZ3fP2VxIgeR28Y90ZStd3F9VuA5RVynb/wh
# ITPAo9b75Zr4Ta6Mj3URm26QZYMn/FnbuTegcoRcFEZ9FOqM5T6MTdtr/n74lIT/
# ug0eeOzmZ6QTFg33otX+bFRsIolvykE1jive4PuESaT8zzVeFWDAMDtozNgLctkG
# D1ZjkEyZtJrLl5ya0m5doH/ScpaZCZVl6pNUOCybMc/kxC6EAmSJY24L0yYKD1Nk
# ddsnb/ItVKi/2nXpQNMu1PT5prW83vV8d67WowuUs0HdY4H8AMLGvdL/WHEj3Znq
# MqAQQP9u3Ai9t+5eQ02GDwy0ODjdzi0xlp70W+ow63/0++YDEX1M0iwgUHwbrJvf
# pklkZQvw3+kv3vUPItdwroczk9icflf55W1zOEKAcJVAIXpcMCU9AgMBAAGjggGV
# MIIBkTAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBQUyWOKMC7USvtulPPm40B+9ezN
# 4jAfBgNVHSMEGDAWgBTvb1NK6eQGfHrK4pBW9i/USezLTjAOBgNVHQ8BAf8EBAMC
# B4AwFgYDVR0lAQH/BAwwCgYIKwYBBQUHAwgwgZUGCCsGAQUFBwEBBIGIMIGFMCQG
# CCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20wXQYIKwYBBQUHMAKG
# UWh0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNFRp
# bWVTdGFtcGluZ1JTQTQwOTZTSEEyNTYyMDI1Q0ExLmNydDBfBgNVHR8EWDBWMFSg
# UqBQhk5odHRwOi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRU
# aW1lU3RhbXBpbmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcmwwIAYDVR0gBBkwFzAI
# BgZngQwBBAIwCwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4ICAQCNxTphHp1S
# Ct+ZrAmAfn0oQLFr0mLywSLaDXQIENoyKqxrFbJblzCVP/pkXmwXOdrOpWygLzlT
# 12os5ipDCy35RBCg2UMeApEtrfGhz45F4Wt4WGdNdIbRWt3YTYJmpR+b7lr4d7Uw
# n+H600u4D7RnOGf8Wj4UNgAdZkfHhHv1mx9EVh71SJelcEN/oORSjXzdjfw1iZH9
# d8Nh/thn6hH23d+VsPAr6GAYyzSA02nXD1nYLI7Ijmiv+xLCiYC41DSFYL3GhTiy
# 0PxpawPtGRyaBVGzq+UiTfM8pD7KVyF5aQyWP4KhVGUUTnmm/RlYJoW3TiXA/+t0
# YcT2oRVBm3JETjajHug2AL+v5jhtKVnd3D0rbHXEu27o+Q8p4sEWPMqKDB+qbceb
# 6T/6WcwTwXmQ9lOCLLYcsQeSWmvKqzpAec9etE14jOQAzLKWdE3w/TCaKtLRaRT7
# LCkRYVnhA2D73FLje1O5b3HR5eHs0NzU/+xX7NbEdcofy0W3Wdwd1XOqtlpg/Jgw
# tKfZM5dqO94lbUveOiJBI+xZEbGRsMNbXmMREUTgu+Oca7Y73MPWcslIx2VhkSKS
# XjDbD6rgg39H5Mh7QfieAIjWagkJNt68Yfim6cjEzVSiLSeZfdkr5dtFPTW6jATl
# WJdYeeDRGCyatf8R1hSjzSvdN8yWQPT9gzCCBzMwggUboAMCAQICEA2lFIZwJJS8
# c3wtEmMVlPEwDQYJKoZIhvcNAQELBQAwWjELMAkGA1UEBhMCTFYxGTAXBgNVBAoT
# EEVuVmVycyBHcm91cCBTSUExMDAuBgNVBAMTJ0dvR2V0U1NMIEc0IENTIFJTQTQw
# OTYgU0hBMjU2IDIwMjIgQ0EtMTAeFw0yNjAzMDIwMDAwMDBaFw0yNzA2MDMyMzU5
# NTlaMHkxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpOZXcgTWV4aWNvMREwDwYDVQQH
# EwhDb3JyYWxlczEgMB4GA1UEChMXTWF1bGUgVGVjaG5vbG9naWVzLCBMTEMxIDAe
# BgNVBAMTF01hdWxlIFRlY2hub2xvZ2llcywgTExDMIICIjANBgkqhkiG9w0BAQEF
# AAOCAg8AMIICCgKCAgEA405RMEf+gTALcHgTvYpBVK47g85sfrdA7AcQMhlEgvnQ
# D0CKFGJslMouuo6t1kJho1IGE+w+JILQ11wz9TNaGq20eTPuC6dtXaZe8mIHMiOQ
# /gXQiDgP/b74T0xZzUe8PvK8ZVH+CRxGmgvY3Gwd+UkFe+XlA5WW7FZJljriACEY
# +FJay6Gk9y16Ghb6J5utjQJEeKXGAsjJp+GDx9LNhMZEW2mKw10warcZmzU6PAk6
# Bj/huN5h99RrV3s+4IpazdQmjlI5nuvF1BaH4XP6/nMzRVSqGYV7ANekkZTaa5Fu
# QUppuj2FgM7sIVZkzqEF1uQJrxSK0/loEWtefCAgXil8ZIFWl/PUMnO/ks2uPLoa
# EgPWeEjNZT8yN9SmgCfNESpb9voJFOw8NMIR6IqWM5UEQYU0A5xnAeBhibtP2BOa
# 4bH9s8KdGG+DsZpuCPMDv/9LS2YUsnGwNLtzvfnOx81O34OceAMT4Eo5wAfxYGlP
# Tsl4KHmtP0jaoD9RXI8VQhQvCSA49naI/Zahn1DdVf7ix64792CMqveW/LFY/FYl
# lLV4F96t8jcvi23bOasqPIPHxO1SDHhO4tGTbS5tq50AYZOLWrb7U899LEn/LfTU
# XcToPN4RfW/Pg3SB7Q+pI5V2vemteIZuVLBJ9yh70PrChpY0O8T3LzPkwmIReCkC
# AwEAAaOCAdQwggHQMB8GA1UdIwQYMBaAFMn8EO9QyMtrf70IRO86YpPtW16aMB0G
# A1UdDgQWBBS4gw5O24Kh4dLnb/qbH2fxlwUijjA+BgNVHSAENzA1MDMGBmeBDAEE
# ATApMCcGCCsGAQUFBwIBFhtodHRwOi8vd3d3LmRpZ2ljZXJ0LmNvbS9DUFMwDgYD
# VR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMDMIGXBgNVHR8EgY8wgYww
# RKBCoECGPmh0dHA6Ly9jcmwzLmRpZ2ljZXJ0LmNvbS9Hb0dldFNTTEc0Q1NSU0E0
# MDk2U0hBMjU2MjAyMkNBLTEuY3JsMESgQqBAhj5odHRwOi8vY3JsNC5kaWdpY2Vy
# dC5jb20vR29HZXRTU0xHNENTUlNBNDA5NlNIQTI1NjIwMjJDQS0xLmNybDCBgwYI
# KwYBBQUHAQEEdzB1MCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2VydC5j
# b20wTQYIKwYBBQUHMAKGQWh0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9Hb0dl
# dFNTTEc0Q1NSU0E0MDk2U0hBMjU2MjAyMkNBLTEuY3J0MAkGA1UdEwQCMAAwDQYJ
# KoZIhvcNAQELBQADggIBAACeH7mDMx2b2AunxE/pho1rcPKjLwGv2WECIUXDOF7M
# 7P9nPsZNuE1u93ztEFFxc8tkYwIXRoXweQ7tW8BlJoVHxA4Bxi7ZozZPMEUrhUc2
# SdJAPXBd/k0UIl+Zj1KzpBkWiFV5MyXNv0N0YpBGt36GB2v9yOfUIxDk6y95rs7k
# 8oQZ/HdELvnoUPhIN+65H01japtITcGO13/cvFcE2lAuSXyy+oT7qRV4QQyp1ykx
# AGK3uS+lTqCcojTTm1lw2MgtVpA2TzK80P7XBWA62cSu1PtULULTCNibKvHimYSI
# wcboxm4Lqe6dF8MYkAO0n1zUeI3dxq4DtKc1JsZ7xF9mQevuso299AfuCeD35sRo
# FVcdx4OxrULLIaelOEv4xap5wjQZLaNEI7N354AQfBucgohvytE2sQ7vcPomaJEM
# V0+vc0TvZ/qwY2vnWPBqw8Q7SMidZ+7sk6YQ5IiyILphytDVTBz/878UqNofpn5D
# RHxt6EaBao81BX9EgbAnPKbsFAzVcm/uzt2oBYlrGccG+DQi0/k+6XzylWmQVu3y
# oAtIOSF7UClzvRae6JsWEUi/4KFNGA9zxQRQD+IEjhv2nSxQQDlKGWzoMqGM+aGR
# 9nEGH6cXzRujUpFBlKxNupzobg9gjDXSLkP234HOeDCS2WGSU2C1CQvjybdp/rxZ
# MYIGSjCCBkYCAQEwbjBaMQswCQYDVQQGEwJMVjEZMBcGA1UEChMQRW5WZXJzIEdy
# b3VwIFNJQTEwMC4GA1UEAxMnR29HZXRTU0wgRzQgQ1MgUlNBNDA5NiBTSEEyNTYg
# MjAyMiBDQS0xAhANpRSGcCSUvHN8LRJjFZTxMA0GCWCGSAFlAwQCAQUAoIGEMBgG
# CisGAQQBgjcCAQwxCjAIoAKAAKECgAAwGQYJKoZIhvcNAQkDMQwGCisGAQQBgjcC
# AQQwHAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIE
# ILaU9YwsrnStDELAMElzJKMZAjcaykVSlWTqxJJ4k4TuMA0GCSqGSIb3DQEBAQUA
# BIICAARL6H+/K78assAMLswLGsOugzNlGlImyf+jTrDvhSoJdc6PCJrZhhR48FeT
# JYUo/GZXkJw8fTbBDNi18DvM4zdaqnvweHuReduMha7igIQhya61yys0MKdjJkGX
# QDTqc7aahcuxMjc47tNUYDrALU3V0QQSMCridx39k6i3wmo7l4TAYSB2RimgLd8W
# Kub82n5CBOVi5PksPwujIrAG/35ytX3iWFJkGBPnK98V3OKKFDKFWlMUr3mrjABG
# 6fRI1/rvdthwM4V7+idQQiAYuy0VCswrDcQcU3iKetacKY9MYBS5h81kItlzYKfn
# NKfIKayDs489ZKUOIc1HEk6mF3FCSpiQcTDPf93Qx0e65G6ZhSoOVgC289rknQtY
# H5Ewz6ImObnUXdzefDQrzJNw6PZ+b+YdrPiR3kfwCpGJPHWYmZ8IjDKx4bSq20aS
# EMahrddViaNOH4bob7VMYCdhAi8VW5D5eE9oxtWYFxUADmwJszBi0246Vq/OxH53
# N7Bq1qlIvHvY9rwyygTKjHgjCAJ4raW5LpyG+t3NjNtkd3h0YNmQ3Ktxfy6XCDX8
# Zj6+e11T+35TsHQIMZwGXo2vCS3CA7ySVxj1vLsnhC/FIkPo4/20b5a3C25JvDfs
# 11oQjIUkH8Wo5r5PfLa64q7OFyE4llBHCdhP7aBaJzJ47xdHoYIDJjCCAyIGCSqG
# SIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRp
# Z2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVT
# dGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIY
# NTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJ
# KoZIhvcNAQkFMQ8XDTI2MTIwNjIwMzIyM1owLwYJKoZIhvcNAQkEMSIEIO8W/V9I
# gXqHGfhPJsaXkCJrYvlwWKH34tcM+ihkl+1qMA0GCSqGSIb3DQEBAQUABIICAEmD
# p/xrxfZm/qjJwJyqskN2+CcSJsoF59mEAWV/oFaFy8HOJnIWI5S+CcjMHtjdJso8
# BieQfpNd68IC7IL0SAF9vyujDnx9HHrt5lSnSUABjb8xDcKRn/X7U9k0MEvmMM8b
# 9/JiEveyELuiOJENU8Nlb4jN8r9fjuv+ZyVYHWt7uc/nW8smqesGcmI536iR6vOL
# tg7V/sOEaK+G6R3qZkiFBHJ420OswZsQQF4laflH2XVeWq3xtkURBJ+ekZfZiw3q
# a3QdPFdFOayiQjMb2tfNAOINmIER034cJ+gis4+RZsgCpBCkE1btURAAIz+J8aa+
# cgzRWcf1CBs04ogHm/9/+YsGInqe2jhjTTM2fk617dJFOHHTbzjynwtk9vFxOHK5
# PTScSo+ZEdqMbRThzCpEIc8x9xps5R5dHndxhyKyiLZJ5nzDWRCednU1BArVkOQL
# kWC0MH6+bm2zQ8jGgMFSIiiQTeuRvEVcR9nLbb5iRR59YzGoGDlgo3/ewzch0qRu
# +K//8qkw9olExkbpwxmPowTwUu+EqzgXk/XFJEe2WXEJvm/iWHgV7QR6PlLtk7IY
# G7Wm+dfhb3R9Csx1vW+9u1uB4OksA/GSQgIwBn7ukTyEYqMHY7pACh3TWlDQ/MME
# 5V4x85K3a53RI9M14PB1yUk/8MPEzknJNeGUFkuh
# SIG # End signature block
