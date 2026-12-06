<#
.SYNOPSIS
	Starts automatic services that are not running, skipping services that are designed to stop on their own.
.DESCRIPTION
	Finds every service on the local computer whose startup type is Automatic (including Automatic
	(Delayed Start)) and that is not running, then starts it (or resumes it, if paused).

	Services that Windows or their vendor expect to run briefly and then stop are skipped, so they are
	not restarted every time this script runs:
	  * Services on the built-in exclusion list (browser updaters, .NET optimization, Software
	    Protection, and similar). Use -ExcludeService to add more, or -NoDefaultExclusions to turn
	    the built-in list off.
	  * Trigger-start services. Windows starts these on demand and lets them stop when idle. Use
	    -IncludeTriggerStart to start them anyway.
	  * Per-user services (CDPUserSvc_xxxxx and similar), which belong to a signed-in user session.

	Services matching -PriorityService are started first, in the order given. By default that is the
	Duo Security Authentication Proxy, Microsoft Azure AD Sync (Entra Connect) and 3CX services.

	Each start waits up to -TimeoutSeconds for the service to reach Running, and a failed start is
	retried -RetryCount times. The script only acts on the local computer. To run it on another
	computer, use Invoke-Command -ComputerName <name> -FilePath <path to this script>.

	Exit code: 0 when every service it tried to start is running, 1 when any start failed or the
	script could not run. Scheduled Task "Last Run Result" shows this.
.PARAMETER ExcludeService
	Additional service names or display names to skip. Wildcards are allowed (for example 'HP*').
	An exclusion always wins, even over -PriorityService.
.PARAMETER NoDefaultExclusions
	Do not use the built-in exclusion list. Per-user services are still skipped.
.PARAMETER IncludeTriggerStart
	Also start trigger-start services. Services matching -PriorityService are started even when
	they are trigger-start.
.PARAMETER PriorityService
	Service names or display names (wildcards allowed) to start before all others, in this order.
	Defaults to 'DuoAuthProxy', 'Duo Security Authentication Proxy*', 'ADSync', '3CX*'.
.PARAMETER TimeoutSeconds
	How long to wait for each service to reach Running. Defaults to 60. Range 5-600.
.PARAMETER RetryCount
	How many times to retry a service that failed to start, 10 seconds apart. Defaults to 1. Range 0-5.
.PARAMETER LogPath
	Optional path to a log file. Each run appends a summary line plus a line for every service it
	starts or fails to start. The file is rolled over to <LogPath>.old at 5 MB.
.PARAMETER WriteEventLog
	Also write to the Application event log (source 'MauleTech-StartService') when a service is
	started (event 1000, Information) or fails to start (event 1001, Error). Useful for RMM alerting.
.EXAMPLE
	.\Invoke-StartService.ps1
	Starts stopped automatic services on this computer, skipping run-once and trigger-start services.
.EXAMPLE
	.\Invoke-StartService.ps1 -WhatIf -Verbose
	Shows which services would be started, and why each skipped service was skipped.
.EXAMPLE
	.\Invoke-StartService.ps1 -ExcludeService 'Net Driver HPZ12','SomeVendorUpdater*' -LogPath "$env:SystemDrive\IT\Logs\StartService.log"
	Adds two exclusions and logs the results.
.EXAMPLE
	Invoke-Command -ComputerName APP01 -Credential $Cred -FilePath .\Invoke-StartService.ps1
	Runs the script on APP01.
.NOTES
	Originally based on Invoke-StartService by Karl Mitschke (2011). Rewritten for MauleTech.
	Requires Windows PowerShell 3.0 or later and an elevated session (SYSTEM or Administrator).
	Set-AutoServiceStartTask (PS-Set.psm1) installs this script and schedules it.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param (
	[Parameter()]
	[string[]]$ExcludeService,

	[Parameter()]
	[switch]$NoDefaultExclusions,

	[Parameter()]
	[switch]$IncludeTriggerStart,

	[Parameter()]
	[string[]]$PriorityService = @('DuoAuthProxy', 'Duo Security Authentication Proxy*', 'ADSync', '3CX*'),

	[Parameter()]
	[ValidateRange(5, 600)]
	[int]$TimeoutSeconds = 60,

	[Parameter()]
	[ValidateRange(0, 5)]
	[int]$RetryCount = 1,

	[Parameter()]
	[string]$LogPath,

	[Parameter()]
	[switch]$WriteEventLog
)

#region Built-in exclusions
# Services that are set to Automatic but are designed to run once (or briefly) and stop themselves.
# Matched against both the service name and the display name. Wildcards allowed.
$DefaultExclusions = @(
	'clr_optimization_*'          # .NET Runtime Optimization (NGEN): compiles, then stops
	'gupdate', 'gupdatem'         # Google Update (legacy)
	'GoogleUpdater*'              # Google Updater (current; name includes the version number)
	'edgeupdate', 'edgeupdatem'   # Microsoft Edge Update
	'brave', 'bravem'             # Brave Update
	'MozillaMaintenance'          # Mozilla Maintenance Service
	'dbupdate', 'dbupdatem'       # Dropbox Update
	'sppsvc'                      # Software Protection: delayed and trigger start, stops when idle
	'MapsBroker'                  # Downloaded Maps Manager: delayed start, stops when idle
	'RemoteRegistry'              # Remote Registry: stops itself when idle on 2012 and later
	'tiledatamodelsvc'            # Tile Data model server (2012 R2 / 2016)
	'UsoSvc'                      # Update Orchestrator: delayed start, stops when idle
	'DoSvc'                       # Delivery Optimization: delayed start, stops when idle
	'BITS'                        # Background Intelligent Transfer: stops when its queue is empty
	'Net Driver HPZ12'            # HP printer driver helper: started on demand
	'Pml Driver HPZ12'            # HP printer driver helper: started on demand
)
#endregion

#region Helpers
Add-Type -AssemblyName System.ServiceProcess
$Computer = $env:COMPUTERNAME
$EventSource = 'MauleTech-StartService'

function Write-StartServiceLog {
	param (
		[string]$Message,
		[ValidateSet('INFO', 'WARN', 'ERROR')]
		[string]$Level = 'INFO'
	)
	Write-Verbose $Message
	if (-not $LogPath -or $WhatIfPreference) { return }
	try {
		$Line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
		Add-Content -LiteralPath $LogPath -Value $Line -Encoding ASCII -ErrorAction Stop
	} catch {
		Write-Warning "Could not write to log file $LogPath : $($_.Exception.Message)"
	}
}

function Write-StartServiceEvent {
	param (
		[System.Diagnostics.EventLogEntryType]$EntryType,
		[int]$EventId,
		[string]$Message
	)
	if (-not $WriteEventLog -or $WhatIfPreference) { return }
	try {
		if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
			[System.Diagnostics.EventLog]::CreateEventSource($EventSource, 'Application')
		}
		[System.Diagnostics.EventLog]::WriteEntry($EventSource, $Message, $EntryType, $EventId)
	} catch {
		Write-Warning "Could not write to the Application event log: $($_.Exception.Message)"
	}
}

function Test-ServiceMatch {
	# True when the service name or display name matches any of the patterns
	param ($Service, [string[]]$Pattern)
	foreach ($P in $Pattern) {
		if ([string]::IsNullOrWhiteSpace($P)) { continue }
		if (($Service.Name -like $P) -or ($Service.DisplayName -like $P)) { return $true }
	}
	return $false
}

function Get-PriorityIndex {
	# Position of the first -PriorityService pattern the service matches, or MaxValue if none
	param ($Service)
	if (-not $PriorityService) { return [int]::MaxValue }
	for ($i = 0; $i -lt @($PriorityService).Count; $i++) {
		if (Test-ServiceMatch -Service $Service -Pattern $PriorityService[$i]) { return $i }
	}
	return [int]::MaxValue
}

function Get-ServiceRegistryInfo {
	# Trigger-start services have TriggerInfo subkeys. Per-user services have the 0x40 bit
	# (SERVICE_USER_SERVICE) set in their Type value.
	param ([string]$Name)
	$Key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
	$Info = @{ IsTriggerStart = $false; IsPerUser = $false }
	try {
		$Info.IsTriggerStart = (@(Get-ChildItem -LiteralPath (Join-Path $Key 'TriggerInfo') -ErrorAction SilentlyContinue).Count -gt 0)
		$Type = (Get-ItemProperty -LiteralPath $Key -Name 'Type' -ErrorAction Stop).Type
		$Info.IsPerUser = (([int]$Type -band 0x40) -ne 0)
	} catch {
		Write-Verbose "Could not read registry settings for service '$Name': $($_.Exception.Message)"
	}
	return $Info
}

function Get-InnermostMessage {
	param ([System.Exception]$Exception)
	while ($Exception.InnerException) { $Exception = $Exception.InnerException }
	return $Exception.Message
}
#endregion

#region Preflight
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
	[Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin -and -not $WhatIfPreference) {
	Write-Error "Invoke-StartService must run elevated (as SYSTEM or an Administrator) to start services on $Computer."
	exit 1
}

if ($LogPath -and -not $WhatIfPreference) {
	try {
		$LogDir = Split-Path -Path $LogPath -Parent
		if ($LogDir -and -not (Test-Path -LiteralPath $LogDir)) {
			New-Item -ItemType Directory -Path $LogDir -Force -ErrorAction Stop | Out-Null
		}
		if ((Test-Path -LiteralPath $LogPath) -and ((Get-Item -LiteralPath $LogPath).Length -gt 5MB)) {
			Move-Item -LiteralPath $LogPath -Destination "$LogPath.old" -Force -ErrorAction Stop
		}
	} catch {
		Write-Warning "Could not prepare log file $LogPath : $($_.Exception.Message)"
	}
}

$Exclusions = @()
if (-not $NoDefaultExclusions) { $Exclusions += $DefaultExclusions }
if ($ExcludeService) { $Exclusions += $ExcludeService }
#endregion

#region Find candidates
$Filter = "StartMode='Auto' AND State<>'Running'"
try {
	if (Get-Command -Name Get-CimInstance -ErrorAction SilentlyContinue) {
		$Candidates = @(Get-CimInstance -ClassName Win32_Service -Filter $Filter -ErrorAction Stop)
	} else {
		$Candidates = @(Get-WmiObject -Class Win32_Service -Filter $Filter -ErrorAction Stop)
	}
} catch {
	$Msg = "Could not query services on $Computer : $($_.Exception.Message)"
	Write-StartServiceLog -Message $Msg -Level ERROR
	Write-StartServiceEvent -EntryType Error -EventId 1001 -Message $Msg
	Write-Error $Msg
	exit 1
}

$Selected = New-Object System.Collections.Generic.List[object]
$SkippedCount = 0
foreach ($Svc in $Candidates) {
	$Reg = Get-ServiceRegistryInfo -Name $Svc.Name
	$PriorityIndex = Get-PriorityIndex -Service $Svc
	$Reason = $null
	if (Test-ServiceMatch -Service $Svc -Pattern $Exclusions) {
		$Reason = 'on the exclusion list'
	} elseif ($Reg.IsPerUser) {
		$Reason = 'per-user service'
	} elseif ($Reg.IsTriggerStart -and -not $IncludeTriggerStart -and $PriorityIndex -eq [int]::MaxValue) {
		$Reason = 'trigger-start service (Windows starts it when needed)'
	}
	if ($Reason) {
		$SkippedCount++
		Write-Verbose "Skipping '$($Svc.DisplayName)' ($($Svc.Name)): $Reason"
		continue
	}
	$Selected.Add([pscustomobject]@{
		Name          = [string]$Svc.Name
		DisplayName   = [string]$Svc.DisplayName
		ExitCode      = $Svc.ExitCode
		PriorityIndex = $PriorityIndex
	})
}
$Selected = @($Selected | Sort-Object -Property PriorityIndex, DisplayName)
#endregion

#region Start services
$Started = 0
$Failed = 0
foreach ($Item in $Selected) {
	$Label = "'$($Item.DisplayName)' ($($Item.Name))"
	try {
		$Controller = New-Object System.ServiceProcess.ServiceController($Item.Name)
		$Controller.Refresh()
		$Status = $Controller.Status
	} catch {
		Write-Verbose "Service $Label is no longer present: $(Get-InnermostMessage $_.Exception)"
		continue
	}

	switch ($Status) {
		'Running' { $Verb = $null }
		'Stopped' { $Verb = 'Start' }
		'Paused'  { $Verb = 'Resume' }
		default   { $Verb = 'Wait for' }   # StartPending, StopPending, ContinuePending, PausePending
	}
	if (-not $Verb) {
		Write-Verbose "Service $Label started on its own since the query; nothing to do."
		continue
	}
	if (-not $PSCmdlet.ShouldProcess("$Label on $Computer", "$Verb service")) { continue }

	$Ok = $false
	$LastError = $null
	for ($Attempt = 1; $Attempt -le ($RetryCount + 1); $Attempt++) {
		try {
			$Controller.Refresh()
			if ($Controller.Status -eq 'Stopped') {
				$Controller.Start()
			} elseif ($Controller.Status -eq 'Paused') {
				$Controller.Continue()
			}
			# Pending states fall through and are simply waited on
			$Controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds($TimeoutSeconds))
			$Ok = $true
			break
		} catch {
			try { $Controller.Refresh() } catch { Write-Verbose "Could not refresh status for $Label" }
			$Inner = $_.Exception
			while ($Inner.InnerException) { $Inner = $Inner.InnerException }
			if ($Inner -is [System.ServiceProcess.TimeoutException]) {
				$LastError = "did not reach Running within $TimeoutSeconds seconds (status: $($Controller.Status))"
			} else {
				$LastError = $Inner.Message
			}
			Write-Verbose "Attempt $Attempt for $Label failed: $LastError"
		}
		if ($Attempt -le $RetryCount) { Start-Sleep -Seconds 10 }
	}

	if ($Ok) {
		$Started++
		$Msg = "Started service $Label on $Computer (previous exit code: $($Item.ExitCode))."
		Write-Output $Msg
		Write-StartServiceLog -Message $Msg
		Write-StartServiceEvent -EntryType Information -EventId 1000 -Message $Msg
	} else {
		$Failed++
		$Msg = "Failed to start service $Label on $Computer after $($RetryCount + 1) attempt(s): $LastError"
		Write-StartServiceLog -Message $Msg -Level ERROR
		Write-StartServiceEvent -EntryType Error -EventId 1001 -Message $Msg
		Write-Error $Msg
	}
}
#endregion

#region Summary
if (-not $WhatIfPreference) {
	if ($Selected.Count -eq 0) {
		Write-Output "All automatic services that should be running are running on $Computer."
	}
	$Level = 'INFO'
	if ($Failed -gt 0) { $Level = 'ERROR' }
	Write-StartServiceLog -Message ("Run complete on {0}: {1} started, {2} failed, {3} skipped as run-once, trigger-start or per-user." -f $Computer, $Started, $Failed, $SkippedCount) -Level $Level
}
if ($Failed -gt 0) { exit 1 }
#endregion
