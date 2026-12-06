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

# SIG # Begin signature block
# MIIoCgYJKoZIhvcNAQcCoIIn+zCCJ/cCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDI+xHmi7ijj9Rs
# SfAkaWN6VR1EagZ3q03f8iPze4lixKCCIRYwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# IAJwL0woeGJtRfPL1LDn21UJnydF7ySD/6L9fR9iE4mmMA0GCSqGSIb3DQEBAQUA
# BIICAHot6J4rqOHhhvbwtKkVw8LvDlcgb7c+WkFQmbn5S6b542d/EbIissL7bg+o
# N7ah+e9bTs+Hedpn7064QmvZI4lpVSVvipf1CWf1WTqjctwC9ndQ6K9GBa/F5fqC
# +Jy3bauwNP5ScB8w/3ihy7xi79eKb/nhk35VX5+OYvIH4eoG5qtBLinSJb0CjPoR
# CZE+tmtiTipyVSjG6Xbu0YGCzyMSKhj9N72ImaIy3SedFvC/ZYgz+yqZ+y635Bwl
# RoZCgmyExQ92/eSUXywST/P2Whs2jWEC95DuaGr7LiFV9X7lAc31mm2sOqWhzueR
# UyUp6Yfz/lt3Fu3qg+hgkB02DK9xFu+OCGUt1M/MJv9YQcWIQtXfhwcAeafv5MA8
# NTGh/Alv1JySnH0F8wG+KsviBLO99NXtN25GcuHJ1WSTxuusqHtV987M6vmcH8fY
# OtKcpqO+Gj4Z5rbFjwOrvC+F8NVvnVKhba5UXPCofZU5/ZyQ6SYRkY8qk7Lrilj4
# JOysaEUjUrtxil/EkkH9n3dllXwmoxIKTfkOCXcK74EL1kguZNA+prhq1jRqnYP8
# kyJR3FVVRiTa6hGbsqz+pkvw4PonNgONta0o4lbrA2RAcMnM+ThUqAnbQKytJSnE
# DqH3SCk2RjSHpl+tr98KUnenoAVu/4x7v4yIaMbTf9JPJ3NzoYIDJjCCAyIGCSqG
# SIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRp
# Z2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVT
# dGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIY
# NTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJ
# KoZIhvcNAQkFMQ8XDTI2MTIwNjIwNDA0MFowLwYJKoZIhvcNAQkEMSIEIOjXcSlz
# nxXjpFh3mSZt50PFExECEEO4KPPGh5QA0FLSMA0GCSqGSIb3DQEBAQUABIICAHlX
# H7ZugEDIuMStA8ovxhQeKjnIatSuT7kSq5zr41jGpuw6bMTMoJIqf1C3rsf7y5/m
# 4e2riMVp8WF6XZgiKKmuM6NZLZ57f1wmmSdDz/A6ydFBWgFf4IqaDdIquvwD0Nfl
# yP3AWZRcDxemIBw18kgI3UNPavwN+RyuKeMlSK2z5SG0FCpyPHunHleMfqGnWo8x
# 9/xedlwte4LwBHoB2dE+gVG3O+/IS7yYww6DFVOT4GzNRjd/ZDhjgeBE17TSWtNC
# weDkN3xtpUlaOWrjDP1Z+dq1FHDnWGXb5VZ/DQMUUenmRzF7sDmiIJVPZoSGXXgo
# WVNIQ14uf5fRiteWZplUAuvQhwDyoBhge6/jE3GQUKY6PVlB/yI2j1JKGFuz8C+m
# mopXcFGP4MNrGmAZCKJh5hk/7/WjgLpeFg+kkS1x7UYS9ATxOBZDGtp3l5E7dPUv
# DZ6ZcJeiJSfkiXc8wab4b8bKRFgqgWjSNNc8+Ul4YaCFuMvcAsOz2mKfkvf7Hv1x
# fLUUDPj855zys4VO9uQn8tPFUdm3CvZRx/nuM6jYQ8edzSMF8so3+E3X9JsxLGTJ
# /Om55Z0XTtcZQwnJijEuKJKe1JWZSB6XgOQFuzMAfKkyDkSLklBX+qLGI2ZQtReJ
# TXFhhRCcA/mlW9KX0g/XJ8yebwZu37qxk9T2nxTK
# SIG # End signature block
