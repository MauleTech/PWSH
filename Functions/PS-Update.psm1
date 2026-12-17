function Update-ClaudeCode {
	<#
	.SYNOPSIS
		Updates the system-wide Claude Code install to the newest version on its channel.
	.DESCRIPTION
		Compares the installed version with the newest version on the release channel (from
		downloads.claude.ai, or the npm registry as a fallback) and reinstalls with
		Install-ClaudeCode -Force when the installed version is older. Versions are compared numerically, so a newer local build is never
		treated as out of date.

		The channel is the one recorded at install time unless -Channel is given. Passing a
		different -Channel switches channels; switching from latest to stable can install an
		older version.
		Requires Administrator privileges.
	.PARAMETER Force
		Reinstall even if already on the newest version, or if the registry cannot be reached.
	.PARAMETER Quiet
		Suppress this function's own messages and return only $true/$false. The official
		installer's output is still shown.
	.PARAMETER Channel
		Release channel to update to: latest or stable.
	.EXAMPLE
		Update-ClaudeCode
	.EXAMPLE
		Update-ClaudeCode -Force
	.EXAMPLE
		Update-ClaudeCode -Channel stable
	.NOTES
		Requires: Administrator privileges for system-wide update
	.OUTPUTS
		System.Boolean. $true if Claude Code is installed and current when the function finishes.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[switch]$Force,
		[switch]$Quiet,
		[ValidateSet('latest', 'stable')]
		[string]$Channel
	)

	$Paths = Get-ClaudeCodePath
	$ClaudeExe = $Paths.ClaudeExe

	if (-not (Test-Path -LiteralPath $ClaudeExe)) {
		if (-not $Quiet) {
			Write-Host "[!] Claude Code is not installed." -ForegroundColor Red
			Write-Host "    Run Install-ClaudeCode first." -ForegroundColor Yellow
		}
		return $false
	}

	# Without -Channel this compares against the channel saved at install time
	$Info = Get-ClaudeCodeVersionInfo -ClaudeExe $ClaudeExe -TimeoutSec 15
	$ChannelChanged = $false
	if ($Channel -and ($Channel -ne $Info.Channel)) {
		$ChannelChanged = $true
		$Info = Get-ClaudeCodeVersionInfo -ClaudeExe $ClaudeExe -Channel $Channel -TimeoutSec 15
	}

	$NeedsUpdate = $false
	if ($Force -or $ChannelChanged) {
		$NeedsUpdate = $true
	} elseif (-not $Info.Current) {
		# Cannot read the installed version, so reinstall
		$NeedsUpdate = $true
	} elseif (-not $Info.Latest) {
		if (-not $Quiet) {
			Write-Host "[!] Could not check for updates (downloads.claude.ai and the npm registry unreachable). Installed: $($Info.Current)" -ForegroundColor Yellow
			Write-Host "    Use -Force to reinstall anyway." -ForegroundColor Yellow
		}
		return $false
	} elseif ($Info.UpdateAvailable) {
		$NeedsUpdate = $true
	}

	if (-not $NeedsUpdate) {
		if (-not $Quiet) {
			Write-Host "[OK] Claude Code is up to date ($($Info.Current), $($Info.Channel) channel)" -ForegroundColor Green
		}
		return $true
	}

	if (-not $Quiet) {
		Write-Host "`n=== Updating Claude Code ===" -ForegroundColor Cyan
		if ($Info.Current) { Write-Host "Current version: $($Info.Current)" -ForegroundColor Gray }
		if ($Info.Latest) { Write-Host "Latest version:  $($Info.Latest) ($($Info.Channel) channel)" -ForegroundColor Gray }
	}

	if (-not (Test-IsAdmin)) {
		if (-not $Quiet) {
			Write-Host "[!] Administrator privileges required for update." -ForegroundColor Red
			Write-Host "    Run PowerShell as Administrator and try again." -ForegroundColor Yellow
		}
		return $false
	}

	# Write-Host output goes to the information stream (6), so -Quiet can hide it
	if ($Quiet) {
		$Result = Install-ClaudeCode -Force -Channel $Info.Channel 6>$null
	} else {
		$Result = Install-ClaudeCode -Force -Channel $Info.Channel
	}

	if ($Result -and -not $Quiet) {
		$NewVersion = (Get-ClaudeCodeVersionInfo -ClaudeExe $ClaudeExe -SkipLatest).Current
		if ($NewVersion) { Write-Host "Updated to version: $NewVersion" -ForegroundColor Green }
	}

	return [bool]$Result
}

Function Update-ClaudeDesktop {
	<#
	.SYNOPSIS
		Provisions the newest Claude Desktop MSIX machine-wide so every user (including RDS session users) gets it.
	.DESCRIPTION
		Built for RDS session hosts and other shared machines where Claude Desktop's per-user
		auto-updater is a poor fit, and safe to run on a single-user Windows 11 PC as well.

		The host type decides who owns updates (Anthropic's guidance is to pick one update owner):
		  Shared      - Windows Server (including RD Session Hosts) and Windows Enterprise
		                multi-session. Detected as Win32_OperatingSystem ProductType 2 or 3;
		                multi-session reports 3, the same as Windows Server. IT owns updates: the
		                scheduled task sets disableAutoUpdates = 1 and provisions each newer version,
		                which users get at their next sign-in.
		  Workstation - Any other Windows client (ProductType 1). The in-app updater owns updates, so
		                each user's copy updates itself without signing out. This function still
		                provisions the newest version so new profiles start current, but it never
		                sets disableAutoUpdates. If that policy is already 1 (for example from GPO or
		                Intune), it is left alone and a warning is shown.
		Use -HostType to override the detection.

		1. Downloads the current Claude Desktop MSIX from Anthropic's official endpoint (or uses -MsixPath).
		2. Checks the Authenticode signature with Test-ClaudeCodeSignature (Valid, signed by
		   "Anthropic, PBC"), and that the manifest identity is "Claude" from that publisher.
		3. Compares the MSIX version with the version already provisioned on the machine and skips
		   the install when nothing is newer (unless -Force).
		4. Provisions it with Add-AppxProvisionedPackage, then confirms the provisioned package comes
		   from the expected publisher (package family suffix pzs8sxrjxfjjc). Windows registers the
		   newer version for each user at their next sign-in. Users already signed in keep the old
		   version until they sign out.
		5. On a shared host, optionally sets the HKLM disableAutoUpdates policy so IT owns the update cadence.
		6. Reports users still on older versions and any legacy per-user (Squirrel .exe) installs.

		The download, log and scheduled task script live in $env:ProgramFiles\MauleTech\ClaudeDesktop,
		which is limited to Administrators and SYSTEM. $ITFolder is not used for this, because by
		default it inherits write access for ordinary users from the root of the system drive, and
		the task runs its script (and provisions its download) as SYSTEM.

		Use -RegisterScheduledTask to have this run daily as SYSTEM. The task runs a self-contained
		copy of this function and the helpers it needs, saved when the task is registered, so it does
		not depend on the library being loaded. Re-register after updating the library to refresh it.

		Run in Windows PowerShell 5.1 (powershell.exe). The Appx cmdlets are unreliable in PowerShell 7.
		Requires Administrator privileges.
	.PARAMETER MsixPath
		Use a local or UNC MSIX file instead of downloading. Useful for servers without internet access.
	.PARAMETER Force
		Provision even if the same or newer version is already provisioned.
	.PARAMETER DisableAppAutoUpdate
		Sets HKLM:\SOFTWARE\Policies\Claude\disableAutoUpdates = 1 so the in-app updater stays off and
		this function owns updates. Recommended for RDS. Note that any Claude policy key also hides
		the in-app release channel setting and pins the machine to Stable.
		Ignored, with a message, when the host type is Workstation. Use -HostType Shared to force it.
	.PARAMETER HostType
		Auto (default) detects Shared or Workstation as described above. Shared or Workstation forces
		that behavior. When registering the scheduled task, a forced value is passed to the task.
	.PARAMETER PrereqComponent
		Also install and update machine-wide prerequisites with Install-ClaudeDesktopPrereqs -Update:
		WindowsMcp (Python 3.13+ and uv), Git, NodeJS, Cowork. Prerequisite failures are logged but do
		not fail the Claude update.
	.PARAMETER RegisterScheduledTask
		Creates a daily SYSTEM scheduled task that runs this function. On a shared host the task
		runs it with -DisableAppAutoUpdate. On a workstation it only keeps the provisioned copy
		current for new profiles.
	.PARAMETER UnregisterScheduledTask
		Removes the scheduled task and its script copy. Logs are kept.
	.PARAMETER TaskTime
		Time of day for the scheduled task. Defaults to 3:15 AM.
	.PARAMETER AtStartup
		Also run the scheduled task at boot, in addition to the daily run. On RDS hosts that reboot
		nightly, this provisions the new version before users sign in, so everyone gets it at first logon.
	.PARAMETER StartupDelayMinutes
		Minutes to wait after boot before the startup run (0 to 60). Defaults to 3. Downloads also
		retry for about 5 minutes if the network is not ready.
	.EXAMPLE
		Update-ClaudeDesktop -DisableAppAutoUpdate
	.EXAMPLE
		Update-ClaudeDesktop -MsixPath "\\fileserver\Software\Claude\Claude.msix" -Verbose
	.EXAMPLE
		Update-ClaudeDesktop -RegisterScheduledTask -TaskTime "2:45 AM"
	.EXAMPLE
		Update-ClaudeDesktop -RegisterScheduledTask -AtStartup -StartupDelayMinutes 5
	.EXAMPLE
		Update-ClaudeDesktop -RegisterScheduledTask -AtStartup -PrereqComponent WindowsMcp, Git
	.EXAMPLE
		Update-ClaudeDesktop -DisableAppAutoUpdate -PrereqComponent WindowsMcp, Git, NodeJS
	.EXAMPLE
		Update-ClaudeDesktop -UnregisterScheduledTask
	.EXAMPLE
		Update-ClaudeDesktop -HostType Shared -DisableAppAutoUpdate
		Treats a single-user PC like a shared host, so IT owns updates.
	.NOTES
		Sources: https://support.claude.com/en/articles/12622703-deploy-claude-desktop-for-windows
		         https://support.claude.com/en/articles/12622667-enterprise-configuration
		         https://devblogs.microsoft.com/insidemsix/msix-per-user-vs-all-users/
		         https://learn.microsoft.com/azure/virtual-desktop/windows-multisession-faq (multi-session ProductType)
	.OUTPUTS
		System.Boolean. $true when the provisioned version is current when the function finishes.
	#>
	[CmdletBinding(DefaultParameterSetName = 'Update')]
	[OutputType([bool])]
	param(
		[Parameter(ParameterSetName = 'Update')]
		[string]$MsixPath,

		[Parameter(ParameterSetName = 'Update')]
		[switch]$Force,

		[Parameter(ParameterSetName = 'Update')]
		[switch]$DisableAppAutoUpdate,

		[Parameter(ParameterSetName = 'Update')]
		[Parameter(ParameterSetName = 'Register')]
		[ValidateSet('WindowsMcp', 'Git', 'NodeJS', 'Cowork')]
		[string[]]$PrereqComponent,

		[Parameter(ParameterSetName = 'Update')]
		[Parameter(ParameterSetName = 'Register')]
		[ValidateSet('Auto', 'Shared', 'Workstation')]
		[string]$HostType = 'Auto',

		[Parameter(ParameterSetName = 'Register', Mandatory = $true)]
		[switch]$RegisterScheduledTask,

		[Parameter(ParameterSetName = 'Register')]
		[datetime]$TaskTime = '3:15 AM',

		[Parameter(ParameterSetName = 'Register')]
		[switch]$AtStartup,

		[Parameter(ParameterSetName = 'Register')]
		[ValidateRange(0, 60)]
		[int]$StartupDelayMinutes = 3,

		[Parameter(ParameterSetName = 'Unregister', Mandatory = $true)]
		[switch]$UnregisterScheduledTask
	)

	$TaskName = 'MauleTech - Update Claude Desktop'
	$PublisherSuffix = 'pzs8sxrjxfjjc'
	$DownloadAttempts = 10
	$WorkFolder = Join-Path $env:ProgramFiles 'MauleTech\ClaudeDesktop'
	$TaskScript = Join-Path $WorkFolder 'Update-ClaudeDesktop.ps1'
	$LogFile = Join-Path $WorkFolder 'Update-ClaudeDesktop.log'

	function Initialize-ClaudeDesktopFolder {
		# Administrators and SYSTEM only, nothing inherited, owned by Administrators.
		# The task runs a script from here as SYSTEM and provisions the MSIX downloaded here.
		$Acl = New-Object System.Security.AccessControl.DirectorySecurity
		$Acl.SetAccessRuleProtection($true, $false)
		$Inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
		$Prop = [System.Security.AccessControl.PropagationFlags]::None
		foreach ($Sid in 'S-1-5-18', 'S-1-5-32-544') {
			$Id = New-Object System.Security.Principal.SecurityIdentifier($Sid)
			$Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($Id, 'FullControl', $Inherit, $Prop, 'Allow')))
		}
		$Acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
		if (-not (Test-Path -LiteralPath $WorkFolder)) {
			New-Item -Path $WorkFolder -ItemType Directory -Force -ErrorAction Stop | Out-Null
		}
		Set-Acl -LiteralPath $WorkFolder -AclObject $Acl -ErrorAction Stop
	}

	function Get-ClaudeHostType {
		# ProductType: 1 = workstation, 2 = domain controller, 3 = server. Windows Enterprise
		# multi-session also reports 3, so it is treated as shared along with Windows Server.
		$Os = Get-CimInstance -ClassName Win32_OperatingSystem -Property ProductType, Caption -ErrorAction SilentlyContinue
		if (-not $Os) {
			return [pscustomobject]@{ Type = 'Shared'; Reason = 'OS type could not be read, so treating it as shared (IT owns updates)' }
		}
		if ($Os.ProductType -eq 1) {
			return [pscustomobject]@{ Type = 'Workstation'; Reason = "$($Os.Caption) (single-user)" }
		}
		[pscustomobject]@{ Type = 'Shared'; Reason = "$($Os.Caption) (multi-user)" }
	}

	if (-not (Test-IsAdmin)) {
		Write-Host "Update-ClaudeDesktop must be run as Administrator." -ForegroundColor Red
		return $false
	}
	if ($PSVersionTable.PSEdition -eq 'Core') {
		Write-Host "Run this in Windows PowerShell 5.1 (powershell.exe). Appx cmdlets are unreliable in PowerShell 7." -ForegroundColor Yellow
	}

	if ($HostType -eq 'Auto') {
		$Detected = Get-ClaudeHostType
		$Mode = $Detected.Type
		$ModeReason = "detected: $($Detected.Reason)"
	} else {
		$Mode = $HostType
		$ModeReason = 'set by -HostType'
	}
	if ($Mode -eq 'Shared') { $Owner = 'IT owns updates' } else { $Owner = 'the in-app updater owns updates' }
	Write-Verbose "Host type $Mode ($ModeReason); $Owner."

	#region Scheduled task management
	if ($UnregisterScheduledTask) {
		if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
			Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
			Write-Host "Removed scheduled task '$TaskName'." -ForegroundColor Green
		} else {
			Write-Host "Scheduled task '$TaskName' not found." -ForegroundColor Yellow
		}
		Remove-Item -LiteralPath $TaskScript -Force -ErrorAction SilentlyContinue
		return $true
	}

	if ($RegisterScheduledTask) {
		try {
			Initialize-ClaudeDesktopFolder
		} catch {
			Write-Host "Could not create or secure $WorkFolder : $($_.Exception.Message)" -ForegroundColor Red
			return $false
		}

		# Save a self-contained copy of every function the run needs, so the task does not depend on
		# the library or the internet bootstrap. Keep this list in step with the calls below.
		$Needed = @('Update-ClaudeDesktop', 'Test-IsAdmin', 'Test-ClaudeCodeSignature')
		# Only a shared host hands updates to IT. A forced -HostType is passed on so the task does the same.
		# Both values are limited by ValidateSet, so they are safe to write into the script.
		$TaskArgs = ''
		if ($Mode -eq 'Shared') { $TaskArgs = '-DisableAppAutoUpdate' }
		if ($HostType -ne 'Auto') { $TaskArgs += " -HostType $HostType" }
		if ($PrereqComponent) {
			$Needed += 'Install-ClaudeDesktopPrereqs', 'Get-WinGetPath'
			if ($PrereqComponent -contains 'WindowsMcp') { $Needed += 'Install-WindowsMcpPrereqs' }
			$TaskArgs += " -PrereqComponent $($PrereqComponent -join ',')"
		}
		$ScriptBody = ''
		foreach ($Name in $Needed) {
			$Cmd = Get-Command -Name $Name -CommandType Function -ErrorAction SilentlyContinue
			if (-not $Cmd) {
				Write-Host "$Name is not loaded, so the task cannot include it. Load the PWSH library first: irm ps.mauletech.com | iex" -ForegroundColor Red
				return $false
			}
			$ScriptBody += "Function $Name {`r`n$($Cmd.Definition)`r`n}`r`n`r`n"
		}
		# Transcript captures Write-Host and winget output, which a SYSTEM task otherwise discards
		$TranscriptPath = (Join-Path $WorkFolder 'LastRun.log') -replace "'", "''"
		$ScriptBody += "Start-Transcript -Path '$TranscriptPath' -Force | Out-Null`r`ntry { Update-ClaudeDesktop $TaskArgs | Out-Null } finally { Stop-Transcript | Out-Null }`r`n"
		try {
			Set-Content -LiteralPath $TaskScript -Value $ScriptBody -Encoding ASCII -Force -ErrorAction Stop
		} catch {
			Write-Host "Could not write $TaskScript : $($_.Exception.Message)" -ForegroundColor Red
			return $false
		}

		$Action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$TaskScript`""
		$Trigger = @(New-ScheduledTaskTrigger -Daily -At $TaskTime)
		if ($AtStartup) {
			$BootTrigger = New-ScheduledTaskTrigger -AtStartup
			# Give networking a head start so the download does not race the NIC coming up
			if ($StartupDelayMinutes -gt 0) { $BootTrigger.Delay = "PT$($StartupDelayMinutes)M" }
			$Trigger += $BootTrigger
		}
		$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew
		$Principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
		try {
			Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Description 'Provisions the newest Claude Desktop MSIX machine-wide. Users get it at next sign-in.' -Force -ErrorAction Stop | Out-Null
			Write-Host "Scheduled task '$TaskName' created." -ForegroundColor Green
			Write-Host "  Host:    $Mode ($ModeReason); $Owner" -ForegroundColor Cyan
			Write-Host "  Runs:    daily at $($TaskTime.ToString('h:mm tt')) as SYSTEM" -ForegroundColor Cyan
			if ($AtStartup) { Write-Host "  Also:    at startup, after a $StartupDelayMinutes minute delay" -ForegroundColor Cyan }
			if ($PrereqComponent) { Write-Host "  Prereqs: $($PrereqComponent -join ', ') (installed and kept updated)" -ForegroundColor Cyan }
			Write-Host "  Script:  $TaskScript" -ForegroundColor Cyan
			Write-Host "  Log:     $LogFile" -ForegroundColor Cyan
			Write-Host "  Remove:  Update-ClaudeDesktop -UnregisterScheduledTask" -ForegroundColor Cyan
			return $true
		} catch {
			Write-Host "Failed to create scheduled task: $($_.Exception.Message)" -ForegroundColor Red
			return $false
		}
	}
	#endregion

	try {
		Initialize-ClaudeDesktopFolder
	} catch {
		Write-Host "Could not create or secure $WorkFolder : $($_.Exception.Message)" -ForegroundColor Red
		return $false
	}
	function Write-ClaudeLog([string]$Message, [string]$Color = 'Cyan') {
		Write-Host $Message -ForegroundColor $Color
		Add-Content -LiteralPath $LogFile -Value ("{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) -Encoding ASCII
	}

	Write-ClaudeLog "Host type: $Mode ($ModeReason); $Owner."

	#region Policy
	$PolicyKey = 'HKLM:\SOFTWARE\Policies\Claude'
	$Current = (Get-ItemProperty -Path $PolicyKey -Name disableAutoUpdates -ErrorAction SilentlyContinue).disableAutoUpdates
	if ($Mode -eq 'Workstation') {
		if ($DisableAppAutoUpdate) {
			Write-ClaudeLog "Not setting disableAutoUpdates: on a single-user PC the in-app updater owns updates. Use -HostType Shared to override." 'Yellow'
		}
		if ($Current -eq 1) {
			# Could be deliberate (GPO or Intune), so report it rather than remove it
			Write-ClaudeLog "disableAutoUpdates is already 1 here, so the in-app updater is off and users only get new versions when they sign out. Remove $PolicyKey\disableAutoUpdates if that is not intended." 'Yellow'
		}
	} elseif ($DisableAppAutoUpdate) {
		if (-not (Test-Path $PolicyKey)) { New-Item -Path $PolicyKey -Force | Out-Null }
		if ($Current -ne 1) {
			New-ItemProperty -Path $PolicyKey -Name disableAutoUpdates -Value 1 -PropertyType DWord -Force | Out-Null
			Write-ClaudeLog "Set policy disableAutoUpdates = 1 (IT now owns Claude Desktop updates)." 'Green'
		} else {
			Write-Verbose "Policy disableAutoUpdates already 1."
		}
	}
	#endregion

	#region Current state
	$Provisioned = Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq 'Claude' -and $_.PackageName -like "*_$PublisherSuffix" }
	$ProvisionedVersion = [version]'0.0.0.0'
	if ($Provisioned) { $ProvisionedVersion = ($Provisioned | ForEach-Object { [version]$_.Version } | Sort-Object -Descending | Select-Object -First 1) }
	Write-Verbose "Provisioned version: $ProvisionedVersion"

	$Legacy = Get-ChildItem -Path "$env:SystemDrive\Users\*\AppData\Local\AnthropicClaude" -Directory -ErrorAction SilentlyContinue
	if ($Legacy) {
		Write-ClaudeLog "Legacy per-user (.exe) installs found. These do not update from the MSIX and should be uninstalled per user:" 'Yellow'
		$Legacy | ForEach-Object { Write-ClaudeLog ("  " + $_.Parent.Parent.Parent.Name) 'Yellow' }
	}
	#endregion

	#region Get the MSIX
	$Downloaded = $false
	if ($MsixPath) {
		if (-not (Test-Path -LiteralPath $MsixPath -PathType Leaf)) {
			Write-ClaudeLog "MSIX not found at $MsixPath" 'Red'
			return $false
		}
		$Package = $MsixPath
	} else {
		# Use the native OS architecture; $env:PROCESSOR_ARCHITECTURE reports AMD64 inside x64 emulation on ARM64
		$NativeArch = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE).PROCESSOR_ARCHITECTURE
		if ($NativeArch -eq 'ARM64') { $Arch = 'arm64' } else { $Arch = 'x64' }
		$Uri = "https://claude.ai/api/desktop/win32/$Arch/msix/latest/redirect"
		$Package = Join-Path $WorkFolder "Claude-$Arch.msix"
		Write-ClaudeLog "Downloading Claude Desktop MSIX ($Arch)..."
		[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
		$PrevPref = $ProgressPreference
		$ProgressPreference = 'SilentlyContinue'
		# Retry so a run at boot survives the network not being ready yet (about 5 minutes total)
		for ($Attempt = 1; $Attempt -le $DownloadAttempts; $Attempt++) {
			try {
				Invoke-WebRequest -Uri $Uri -OutFile $Package -UseBasicParsing -ErrorAction Stop
				$Downloaded = $true
				break
			} catch {
				Write-ClaudeLog "Download attempt $Attempt of $DownloadAttempts failed: $($_.Exception.Message)" 'Yellow'
				if ($Attempt -lt $DownloadAttempts) { Start-Sleep -Seconds 30 }
			}
		}
		$ProgressPreference = $PrevPref
		if (-not $Downloaded) {
			Write-ClaudeLog "Download failed after $DownloadAttempts attempts." 'Red'
			Remove-Item -LiteralPath $Package -Force -ErrorAction SilentlyContinue
			return $false
		}
	}
	#endregion

	try {
		#region Verify
		$Sig = Test-ClaudeCodeSignature -Path $Package
		if (-not $Sig.IsValid) {
			Write-ClaudeLog "Signature check failed: $($Sig.Reason)" 'Red'
			return $false
		}
		Write-Verbose "Signature valid: $($Sig.Signer)"

		$Manifest = $null
		try {
			Add-Type -AssemblyName System.IO.Compression.FileSystem
			$Zip = [System.IO.Compression.ZipFile]::OpenRead($Package)
			try {
				$Entry = $Zip.Entries | Where-Object { $_.FullName -eq 'AppxManifest.xml' } | Select-Object -First 1
				if ($Entry) {
					$Reader = New-Object System.IO.StreamReader($Entry.Open())
					try { [xml]$Manifest = $Reader.ReadToEnd() } finally { $Reader.Dispose() }
				}
			} finally {
				$Zip.Dispose()
			}
		} catch {
			Write-ClaudeLog "Could not read the package manifest: $($_.Exception.Message)" 'Red'
			return $false
		}
		if (-not $Manifest) {
			Write-ClaudeLog "AppxManifest.xml was not found in $Package. Is it an .msix (not an .msixbundle)?" 'Red'
			return $false
		}
		$Identity = $Manifest.Package.Identity
		if ($Identity.Name -ne 'Claude' -or $Identity.Publisher -notmatch '(^|,\s*)CN="?Anthropic, PBC"?(,|$)') {
			Write-ClaudeLog "Unexpected package identity '$($Identity.Name)' from '$($Identity.Publisher)'. Aborting." 'Red'
			return $false
		}
		$NewVersion = [version]$Identity.Version
		Write-ClaudeLog "Package version $NewVersion, provisioned version $ProvisionedVersion."
		#endregion

		#region Provision
		if ($NewVersion -le $ProvisionedVersion -and -not $Force) {
			Write-ClaudeLog "Provisioned version is already current. Nothing to do." 'Green'
		} else {
			Write-ClaudeLog "Provisioning Claude Desktop $NewVersion for all users..."
			# Anthropic's documented command uses -Regions all. Microsoft documents -Regions as a client
			# OS option, so if it is rejected (for example on Windows Server), retry once without it.
			$ProvisionArgs = @{ Online = $true; PackagePath = $Package; SkipLicense = $true; Regions = 'all'; ErrorAction = 'Stop' }
			$Done = $false
			while (-not $Done) {
				try {
					Add-AppxProvisionedPackage @ProvisionArgs | Out-Null
					$Done = $true
				} catch {
					# 0x80073D06 = a newer version is already installed, which is fine
					if ($_.Exception.Message -match '0x80073D06') {
						Write-ClaudeLog "A newer version is already present. Treating as success." 'Yellow'
						$Done = $true
					} elseif ($ProvisionArgs.ContainsKey('Regions')) {
						Write-ClaudeLog "Provisioning with -Regions all failed ($($_.Exception.Message)). Retrying without -Regions." 'Yellow'
						$ProvisionArgs.Remove('Regions')
					} else {
						Write-ClaudeLog "Provisioning failed: $($_.Exception.Message)" 'Red'
						return $false
					}
				}
			}
			$Check = Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq 'Claude' -and $_.PackageName -like "*_$PublisherSuffix" -and [version]$_.Version -ge $NewVersion }
			if (-not $Check) {
				Write-ClaudeLog "Provisioning did not register a Claude package from the expected publisher ($PublisherSuffix)." 'Red'
				return $false
			}
			Write-ClaudeLog "Provisioned Claude Desktop $NewVersion. Users get it at their next sign-in." 'Green'
		}
		#endregion

		#region Report users behind
		$Registered = Get-AppxPackage -AllUsers -Name Claude -ErrorAction SilentlyContinue | Where-Object { $_.PackageFamilyName -eq "Claude_$PublisherSuffix" }
		foreach ($Pkg in $Registered) {
			if ([version]$Pkg.Version -lt $NewVersion) {
				$Names = ($Pkg.PackageUserInformation | Where-Object { $_.InstallState -eq 'Installed' } | ForEach-Object {
					if ($_.UserSecurityId.Username) { $_.UserSecurityId.Username } else { $_.UserSecurityId.Sid }
				}) -join ', '
				if ($Names) {
					if ($Mode -eq 'Workstation') {
						Write-ClaudeLog "On $($Pkg.Version), and the in-app updater will update them: $Names"
					} else {
						Write-ClaudeLog "Still on $($Pkg.Version) until next sign-in: $Names" 'Yellow'
					}
				}
			}
		}
		#endregion

		#region Prerequisites (failures are logged but do not fail the Claude update)
		if ($PrereqComponent) {
			Write-ClaudeLog "Checking prerequisites: $($PrereqComponent -join ', ')"
			if (-not (Get-Command -Name Install-ClaudeDesktopPrereqs -CommandType Function -ErrorAction SilentlyContinue)) {
				Write-ClaudeLog "Install-ClaudeDesktopPrereqs is not loaded. Skipping prerequisites." 'Yellow'
			} else {
				$PrereqOk = $false
				try {
					$PrereqOk = Install-ClaudeDesktopPrereqs -Component $PrereqComponent -Update
				} catch {
					Write-ClaudeLog "Prerequisite check stopped: $($_.Exception.Message)" 'Yellow'
				}
				if ($PrereqOk) {
					Write-ClaudeLog "Prerequisites are installed and current." 'Green'
				} else {
					Write-ClaudeLog "One or more prerequisites failed. See the output above or run Install-ClaudeDesktopPrereqs -Verbose." 'Yellow'
				}
			}
		}
		#endregion
		return $true
	} finally {
		if ($Downloaded) { Remove-Item -LiteralPath $Package -Force -ErrorAction SilentlyContinue }
	}
}

Function Update-DellPackages {
	<#
	.SYNOPSIS
		Uses the CLI version of Dell Command | Update to install any missing drivers/firmwares/Bios and update existing ones.
	.DESCRIPTION
		Installs or updates Dell Command | Update, then runs its CLI to apply every driver,
		firmware and BIOS update Dell publishes for the model.

		Dell Command | Update will not install unless its .NET Desktop Runtime prerequisite
		is already present, and the major version it wants changes between DCU releases:
		DCU 5.5.0 through 5.7.0 want .NET Desktop Runtime 8 (8.0.8 or newer), while
		DCU 5.7.1 and newer want .NET Desktop Runtime 10 (10.0.8 or newer). When the runtime
		is missing, the Dell installer exits with code 4 (DEP_HARD_ERROR), which Chocolatey
		reports as "A fatal error occurred during installation process". That is the usual
		failure on a freshly imaged machine, where no .NET Desktop Runtime is present yet.

		Rather than hard coding one runtime, the prerequisite is chosen from the DCU version
		that is about to be installed. If the install still fails, the prerequisite the
		installer named in its own log is installed and the install is retried, then the
		other package source is tried (winget when Chocolatey failed, and the reverse).
		Runtimes that are already present are left alone, so a re-run does not pull down
		another 100MB of installers or create an avoidable pending reboot.

		dcu-cli exit codes are translated to readable output, so "no updates found" (500) and
		"reboot required" (1) stop looking like failures.
	.PARAMETER EnableAdvancedDriverRestore
		Enables Advanced Driver Restore in Dell Command | Update, allowing restoration to any
		previously installed driver version.
	.LINK
		https://www.dell.com/support/kbdoc/en-us/000177325/dell-command-update
	.LINK
		https://www.dell.com/support/manuals/en-us/command-update/dcu_rg/command-line-interface-error-codes
	.EXAMPLE
		Update-DellPackages
	.EXAMPLE
		Update-DellPackages -EnableAdvancedDriverRestore
	#>
	[CmdletBinding()]
	Param(
		[Parameter()]
		[switch]$EnableAdvancedDriverRestore
	)

	Write-Host "Dell Updates"

	$Manufact = (Get-CimInstance -Class Win32_ComputerSystem).Manufacturer
	If ($Manufact -notmatch "Dell" -and $Manufact -notmatch "Alienware") {
		Write-Host "This is not a Dell Computer"
		Write-Host "`nEnd of Dell Updates"
		Return
	}

	# ProgramW6432 always points at the 64 bit Program Files, even from a 32 bit
	# powershell.exe under WOW64 where $env:ProgramFiles resolves to Program Files (x86).
	# RMM tools regularly launch the 32 bit host, and without this the 64 bit DCU install
	# is invisible and gets reinstalled on every run.
	$ProgramFiles64 = If ($env:ProgramW6432) { $env:ProgramW6432 } Else { $env:ProgramFiles }
	$DCUx86 = Join-Path -Path ${env:ProgramFiles(x86)} -ChildPath "Dell\CommandUpdate\dcu-cli.exe"
	$DCUx64 = Join-Path -Path $ProgramFiles64 -ChildPath "Dell\CommandUpdate\dcu-cli.exe"
	$ChocoLog = Join-Path -Path $env:ProgramData -ChildPath "chocolatey\logs\chocolatey.log"

	# Decide the install source ONCE and reuse for both the available-version check
	# and the actual install. Mixing sources (e.g. check via choco, install via winget)
	# causes upgrade loops when the two catalogs disagree on the latest version.
	$IsSystem      = $(whoami) -eq "nt authority\system"
	$InstallSource = If (Get-Command winget -ErrorAction SilentlyContinue) { 'winget' } Else { 'choco' }
	Write-Host "DCU package source for this run: $InstallSource" -ForegroundColor Cyan

	# A pending reboot does not stop the run, but it is the most common reason a Dell
	# installer or dcu-cli refuses to do anything, so say so up front.
	If (Get-Command Test-PendingReboot -ErrorAction SilentlyContinue) {
		If (Test-PendingReboot -Quiet -SkipFileRenameCheck -SkipConfigMgrCheck) {
			Write-Warning "This machine already has a pending reboot. Dell installers and dcu-cli may refuse to run until it is rebooted."
		}
	}

	Function Sync-ProcessPath {
		# An installer that just ran has updated the registry copy of PATH but not this
		# process's copy. Refresh it so freshly installed tools are findable without
		# restarting the session.
		Try {
			$MachinePath = [System.Environment]::GetEnvironmentVariable('Path', 'Machine')
			$UserPath    = [System.Environment]::GetEnvironmentVariable('Path', 'User')
			$Combined    = @($MachinePath, $UserPath) | Where-Object { $_ }
			If ($Combined) { $env:Path = $Combined -join ';' }
		} Catch {
			Write-Verbose "Could not refresh PATH: $_"
		}
	}

	Function Get-DCUCliPath {
		ForEach ($Candidate in @($DCUx64, $DCUx86)) {
			If ($Candidate -and (Test-Path -LiteralPath $Candidate)) { Return $Candidate }
		}
		# Fall back to whatever the uninstall entry recorded, so a change to Dell's install
		# location does not read as "not installed".
		$UninstallKeys = @(
			'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
			'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
		)
		ForEach ($Key in $UninstallKeys) {
			$Entries = Get-ChildItem -Path $Key -ErrorAction SilentlyContinue |
				Get-ItemProperty -ErrorAction SilentlyContinue |
				Where-Object { $_.DisplayName -like 'Dell Command*Update*' -and $_.InstallLocation }
			ForEach ($Entry in $Entries) {
				$Cli = Join-Path -Path $Entry.InstallLocation -ChildPath 'dcu-cli.exe'
				If (Test-Path -LiteralPath $Cli) { Return $Cli }
			}
		}
		Return $null
	}

	Function Wait-DCUCliPath {
		# The package manager can return before the Dell installer has finished dropping
		# files, so poll briefly instead of deciding on a single check.
		Param([int]$TimeoutSeconds = 30)
		$Deadline = (Get-Date).AddSeconds($TimeoutSeconds)
		Do {
			$Cli = Get-DCUCliPath
			If ($Cli) { Return $Cli }
			Start-Sleep -Seconds 2
		} While ((Get-Date) -lt $Deadline)
		Return $null
	}

	Function Get-DotNetDesktopRuntimeVersion {
		# Dell needs the x64 desktop runtime. Reading the shared framework folder avoids
		# depending on dotnet.exe being on PATH, which it often is not under SYSTEM.
		$SharedPath = Join-Path -Path $ProgramFiles64 -ChildPath "dotnet\shared\Microsoft.WindowsDesktop.App"
		If (-not (Test-Path -LiteralPath $SharedPath)) { Return @() }
		Get-ChildItem -Path $SharedPath -Directory -ErrorAction SilentlyContinue | ForEach-Object {
			$Parsed = $null
			If ([System.Version]::TryParse($_.Name, [ref]$Parsed)) { $Parsed }
		}
	}

	Function Test-DotNetDesktopRuntime {
		# .NET patch releases live in the build field: 10.0.8 is major 10, minor 0, build 8.
		Param([int]$Major, [int]$MinimumBuild = 0)
		$Match = @(Get-DotNetDesktopRuntimeVersion | Where-Object { $_.Major -eq $Major -and $_.Build -ge $MinimumBuild })
		Return ($Match.Count -gt 0)
	}

	Function Install-DotNetDesktopRuntime {
		Param([int]$Major, [int]$MinimumBuild = 0)

		If (Test-DotNetDesktopRuntime -Major $Major -MinimumBuild $MinimumBuild) {
			Write-Host -ForegroundColor Green ".NET Desktop Runtime $Major ($Major.0.$MinimumBuild or newer) is already installed."
			Return $True
		}

		Write-Host "Installing .NET Desktop Runtime $Major, required by Dell Command | Update." -ForegroundColor Cyan

		# winget first when it is usable, because it will not force a reinstall of a runtime
		# that is already current. winget is not reachable under SYSTEM, so that case goes
		# straight to Chocolatey rather than paying for a pwsh Core relaunch.
		If (-not $IsSystem -and (Get-Command winget -ErrorAction SilentlyContinue)) {
			Try {
				Invoke-WinGetInstall -Id "Microsoft.DotNet.DesktopRuntime.$Major" | Out-Host
			} Catch {
				Write-Warning "winget could not install .NET Desktop Runtime ${Major}: $_"
			}
			Sync-ProcessPath
		}

		If (-not (Test-DotNetDesktopRuntime -Major $Major -MinimumBuild $MinimumBuild)) {
			If (-not (Get-Command choco -ErrorAction SilentlyContinue)) { Install-Choco | Out-Host }
			Try {
				choco upgrade "dotnet-$Major.0-desktopruntime" --exact -y | Out-Host
			} Catch {
				Write-Warning "Chocolatey could not install .NET Desktop Runtime ${Major}: $_"
			}
			Sync-ProcessPath
		}

		If (Test-DotNetDesktopRuntime -Major $Major -MinimumBuild $MinimumBuild) {
			Write-Host -ForegroundColor Green ".NET Desktop Runtime $Major is installed."
			Return $True
		}

		Write-Warning ".NET Desktop Runtime $Major ($Major.0.$MinimumBuild or newer) is still missing after the install attempt."
		Return $False
	}

	Function Get-DCUPrerequisiteRuntime {
		<#
			Dell changes the required runtime between DCU releases and the installer hard
			fails (exit 4, DEP_HARD_ERROR) instead of pulling it in:
				5.5.0 through 5.7.0 : .NET Desktop Runtime 8, 8.0.8 or newer
				5.7.1 and newer     : .NET Desktop Runtime 10, 10.0.8 or newer
			Anything newer or unparseable is treated as the newest known requirement, and
			whatever the installer actually names is picked up by Get-NamedPrerequisiteRuntime.
		#>
		Param([string]$DCUVersion)
		$Parsed = $null
		If ($DCUVersion -and [System.Version]::TryParse(($DCUVersion -replace '[^0-9\.]', ''), [ref]$Parsed)) {
			If ($Parsed -lt [System.Version]'5.7.1') { Return @{ Major = 8; MinimumBuild = 8 } }
		}
		Return @{ Major = 10; MinimumBuild = 8 }
	}

	Function Get-NamedPrerequisiteRuntime {
		<#
			The Dell installer states the runtime it wants, for example:
			"Microsoft .NET Desktop Runtime 10.0 with version greater than 10.0.7 (x64)
			needs to be installed for this installation to continue."
			Reading that back means the next time Dell moves the prerequisite, this function
			follows it without another code change.
		#>
		Param([datetime]$Since)

		$Logs = @($ChocoLog)
		$Logs += @(Get-ChildItem -Path $env:TEMP -Filter 'dell*.log' -File -ErrorAction SilentlyContinue |
			Sort-Object LastWriteTime -Descending | Select-Object -First 5 -ExpandProperty FullName)

		ForEach ($Log in $Logs) {
			If (-not ($Log -and (Test-Path -LiteralPath $Log))) { Continue }
			# Skip a log left over from an earlier run, so a stale line does not send us
			# installing the wrong runtime. The window is deliberately loose: NTFS updates
			# last-write time lazily while a writer still holds the handle, and the value is
			# rounded down, so an exact comparison against the moment the attempt started
			# rejects logs that were in fact just written.
			If ($Since -and (Get-Item -LiteralPath $Log).LastWriteTime -lt $Since.AddMinutes(-10)) { Continue }

			$Tail = Get-Content -LiteralPath $Log -Tail 500 -ErrorAction SilentlyContinue
			If (-not $Tail) { Continue }

			$Hit = $Tail | Select-String -Pattern '\.NET Desktop Runtime (\d+)\.\d+.*?greater than (\d+)\.(\d+)\.(\d+)' | Select-Object -Last 1
			If ($Hit) {
				$Groups = $Hit.Matches[0].Groups
				# "greater than 10.0.7" means 10.0.8 is the first acceptable build.
				Return @{ Major = [int]$Groups[1].Value; MinimumBuild = ([int]$Groups[4].Value + 1) }
			}

			$Hit = $Tail | Select-String -Pattern '\.NET Desktop Runtime (\d+)\.\d+' | Select-Object -Last 1
			If ($Hit) {
				Return @{ Major = [int]$Hit.Matches[0].Groups[1].Value; MinimumBuild = 0 }
			}
		}
		Return $null
	}

	Function Install-DCU {
		Param([ValidateSet('choco', 'winget')][string]$Source)

		#Starts the IPMI Service if needed
		$IPMIService = (Get-Service -Name IPMIDRV -ErrorAction SilentlyContinue).Status
		If ($IPMIService -and $IPMIService -ne "Running") { Start-Service -Name IPMIDRV -ErrorAction SilentlyContinue }
		Stop-Process -Name DellCommandUpdate -Force -ErrorAction SilentlyContinue

		Try {
			If ($Source -eq 'winget') {
				If (-not $IsSystem) {
					Write-Host "Using winget to install Dell Command Update." -ForegroundColor Cyan
					winget source update | Out-Host
					Invoke-WinGetInstall -Id Dell.CommandUpdate | Out-Host
				} Else {
					Write-Host "Running as SYSTEM; invoking winget via Start-PSWinGet." -ForegroundColor Yellow
					# Update-PowerShellModule must be included in the command so that the spawned pwsh Core
					# session imports Microsoft.WinGet.Client before calling Install-WinGetPackage.
					# When Start-PSWinGet runs in PS5 it spawns a new pwsh process; the module is installed
					# in the caller's session but not auto-imported in the child process.
					Start-PSWinGet -Command 'Update-PowerShellModule -ModuleName Microsoft.WinGet.Client ; Install-WinGetPackage "Dell.CommandUpdate"' | Out-Host
				}
			} Else {
				Write-Host "Using Chocolatey to install Dell Command Update." -ForegroundColor Cyan
				If (-not (Get-Command choco -ErrorAction SilentlyContinue)) { Install-Choco | Out-Host }
				# No --ignore-dependencies here. The old command passed -i, which told Chocolatey
				# to skip the package's own .NET Desktop Runtime dependency, guaranteeing the
				# DEP_HARD_ERROR this function now works to avoid.
				choco upgrade DellCommandUpdate --exact -y --force --ignorechecksums | Out-Host
			}
		} Catch {
			Write-Warning "The $Source install of Dell Command Update threw an error: $_"
		}

		Sync-ProcessPath
		Return [bool](Wait-DCUCliPath -TimeoutSeconds 30)
	}

	Function Install-DCUWithFallback {
		Param([string]$AvailableVersion)

		# Prerequisite first. Without it the Dell installer exits 4 before doing anything.
		If ($AvailableVersion) {
			$Prereq = Get-DCUPrerequisiteRuntime -DCUVersion $AvailableVersion
			$null = Install-DotNetDesktopRuntime -Major $Prereq.Major -MinimumBuild $Prereq.MinimumBuild
		} Else {
			Write-Host "DCU version could not be determined; covering both runtimes DCU 5.x has required." -ForegroundColor Yellow
			$null = Install-DotNetDesktopRuntime -Major 10 -MinimumBuild 8
			$null = Install-DotNetDesktopRuntime -Major 8 -MinimumBuild 8
		}

		# Preferred source first, then the other one. The two catalogs fail independently:
		# a broken package on one still installs cleanly from the other.
		$Sources = @($InstallSource) + @(@('choco', 'winget') | Where-Object { $_ -ne $InstallSource })

		ForEach ($Source in $Sources) {
			If ($Source -eq 'winget' -and -not $IsSystem -and -not (Get-Command winget -ErrorAction SilentlyContinue)) {
				Write-Host "Skipping the winget fallback; winget is not available on this machine." -ForegroundColor Yellow
				Continue
			}

			ForEach ($Attempt in 1..2) {
				Write-Host "Installing 'Dell Command | Update' via $Source (attempt $Attempt of 2)." -ForegroundColor Cyan
				$StartedAt = Get-Date
				If (Install-DCU -Source $Source) {
					Write-Host -ForegroundColor Green "'Dell Command | Update' installed successfully via $Source."
					Return $True
				}
				Write-Warning "'Dell Command | Update' did not install via $Source on attempt $Attempt."

				# Honour whatever prerequisite the installer named before spending another attempt.
				$Named = Get-NamedPrerequisiteRuntime -Since $StartedAt
				If ($Named) {
					Write-Host "The installer asked for .NET Desktop Runtime $($Named.Major) build $($Named.MinimumBuild) or newer." -ForegroundColor Yellow
					If (-not (Install-DotNetDesktopRuntime -Major $Named.Major -MinimumBuild $Named.MinimumBuild)) {
						# The runtime is still missing, so retrying the same source fails identically.
						Break
					}
				} ElseIf ($Attempt -eq 1) {
					Start-Sleep -Seconds 10
				}
			}
		}

		Return $False
	}

	Function Write-DCUResult {
		# https://www.dell.com/support/manuals/en-us/command-update/dcu_rg/command-line-interface-error-codes
		Param([string]$Operation, [int]$ExitCode)
		$Codes = @{
			0    = @{ Text = 'Completed successfully.';                                                   Color = 'Green' }
			1    = @{ Text = 'Completed, but a reboot is required to finish.';                            Color = 'Yellow' }
			2    = @{ Text = 'An unknown application error occurred.';                                    Color = 'Red' }
			3    = @{ Text = 'The system manufacturer is not Dell.';                                      Color = 'Red' }
			4    = @{ Text = 'dcu-cli was not launched with administrative privileges.';                  Color = 'Red' }
			5    = @{ Text = 'A reboot was pending from a previous operation. Reboot and run again.';     Color = 'Yellow' }
			6    = @{ Text = 'Another instance of Dell Command Update is already running.';               Color = 'Yellow' }
			7    = @{ Text = 'Dell Command Update does not support this system model.';                   Color = 'Red' }
			500  = @{ Text = 'No updates were found. The system is already current.';                     Color = 'Green' }
			501  = @{ Text = 'An error occurred while determining the available updates.';                Color = 'Red' }
			502  = @{ Text = 'The operation was cancelled.';                                              Color = 'Yellow' }
			1000 = @{ Text = 'An error occurred retrieving the result of the operation. Retry the run.';  Color = 'Red' }
		}
		If ($Codes.ContainsKey($ExitCode)) {
			Write-Host "dcu-cli $Operation : $($Codes[$ExitCode].Text) (exit code $ExitCode)" -ForegroundColor $Codes[$ExitCode].Color
		} Else {
			Write-Host "dcu-cli $Operation returned exit code $ExitCode." -ForegroundColor Yellow
		}
	}

	#Install and update Chocolatey if Needed. A failure here is not fatal; winget may still
	#be usable, and Install-DCU installs Chocolatey on demand if it turns out to be needed.
	Try {
		If (Get-Command choco -errorAction SilentlyContinue) {
			choco upgrade chocolatey -y
		} Else { Install-Choco }
	} Catch {
		Write-Warning "Chocolatey could not be installed or upgraded: $_"
	}

	Stop-Process -Name DellCommandUpdate -Force -ErrorAction SilentlyContinue

	If (-not (Get-DCUCliPath)) {
		Write-Host "Checking if 'Dell Command | Update' is current."
		#Remove any Windows 10 "Apps"
		Get-ProvisionedAppPackage -Online -ErrorAction SilentlyContinue |
			Where-Object { $_.DisplayName -like "*Dell*Update*" } |
			Remove-ProvisionedAppPackage -Online -ErrorAction SilentlyContinue

		# Scan once to gate the uninstall calls below. Uninstall-Application's
		# internal WMI scan is the expensive part; skipping it when no match
		# exists is the whole point.
		Write-Host "Scanning installed applications for conflicts..." -ForegroundColor Cyan
		$InstalledApps = Get-InstalledApplication

		$Conflicts = @(
			@{ Pattern = 'Dell.*Update';                           App = 'Dell*Update' },
			@{ Pattern = 'Alienware Update for Windows Universal'; App = 'Alienware Update for Windows Universal' }
		)
		ForEach ($c in $Conflicts) {
			If ($InstalledApps.Name -match $c.Pattern) {
				Uninstall-Application -AppToUninstall $c.App
			} Else {
				Write-Host -ForegroundColor Green "No '$($c.App)' found; skipping."
			}
		}
		Get-Package "Dell*Windows 10" -ErrorAction SilentlyContinue | Uninstall-Package -AllVersions -Force -ErrorAction SilentlyContinue
		If (Get-AppxPackage *Dell*Update* -ErrorAction SilentlyContinue) {
			$apps = Get-ChildItem -Path HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall, HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall -ErrorAction SilentlyContinue | Get-ItemProperty | Where-Object { $_.DisplayName -like "Dell*Update*" } | Select-Object -Property DisplayName, UninstallString
			ForEach ($ver in $apps) {
				If ($ver.UninstallString) {
					$uninst = $ver.UninstallString
					Write-Host Uninstalling: $ver.DisplayName
					Start-Process cmd -ArgumentList "/c $uninst /quiet /norestart" -NoNewWindow -Wait -PassThru
				}
			}
		}
	}

	#Compare version numbers of any remaining installed version.
	$DCUInstalledVersion = (Get-Package -Provider Programs -IncludeWindowsInstaller -Name "Dell Command | Update" -ErrorAction SilentlyContinue).Version
	If (-not $DCUInstalledVersion) {
		$InstalledCli = Get-DCUCliPath
		If ($InstalledCli) { $DCUInstalledVersion = (Get-Item -LiteralPath $InstalledCli).VersionInfo.ProductVersion }
	}

	# Query available version from the SAME source that will install it. If the
	# query source and install source can disagree, the installed version will
	# never match what the check reports and every run will trigger a needless
	# uninstall + reinstall.
	$DCUAvailableVersion = $null
	Try {
		Switch ($InstallSource) {
			'winget' {
				$wingetVersionLine = winget show --id Dell.CommandUpdate --accept-source-agreements | Select-String -SimpleMatch "Version:" | Select-Object -First 1
				If ($wingetVersionLine) {
					$DCUAvailableVersion = $wingetVersionLine.Line.Replace("Version: ", "").Trim()
				} Else {
					Write-Host "winget could not determine available DCU version; will rely on installed version check only." -ForegroundColor Yellow
				}
			}
			'choco' {
				$chocoVersionLine = choco search DellCommandUpdate --exact | Select-String -Pattern "DellCommandUpdate " -SimpleMatch | Select-Object -First 1
				If ($chocoVersionLine) {
					$DCUAvailableVersion = $chocoVersionLine.Line.split(" ", [System.StringSplitOptions]::RemoveEmptyEntries)[1]
				} Else {
					Write-Host "choco could not determine available DCU version; will rely on installed version check only." -ForegroundColor Yellow
				}
			}
		}
	} Catch {
		Write-Warning "Could not query the available DCU version from ${InstallSource}: $_"
	}

	# Version strings from either catalog can be shapes [System.Version] refuses, so a bad
	# parse must not take the whole run down with it.
	$DCUNeedsUpgrade = $False
	If ($DCUInstalledVersion -and $DCUAvailableVersion) {
		Try {
			$DCUNeedsUpgrade = ([System.Version]$DCUInstalledVersion -lt [System.Version]$DCUAvailableVersion)
		} Catch {
			Write-Warning "Could not compare DCU versions '$DCUInstalledVersion' and '$DCUAvailableVersion'; leaving the installed version in place."
		}
	}

	If (-not $DCUInstalledVersion) {
		Write-Host "'Dell Command | Update' is not installed, installing now."
		$null = Install-DCUWithFallback -AvailableVersion $DCUAvailableVersion

	} ElseIf ($DCUNeedsUpgrade) {
		Write-Host "'Dell Command | Update' is not current. Updating from version $DCUInstalledVersion to $DCUAvailableVersion."

		#Remove any programs listed through "Add and remove programs"
		Uninstall-Application -AppToUninstall "Dell Command | Update" -ErrorAction SilentlyContinue
		If (-not (Install-DCUWithFallback -AvailableVersion $DCUAvailableVersion)) {
			Write-Warning "The upgrade to $DCUAvailableVersion failed. If the previous version is still present, it will be used for this run."
		}

	} Else {
		Write-Host -ForegroundColor Green "'Dell Command | Update' is current (version $DCUInstalledVersion)."
	}

	#Configure and run Dell Command Update. Install-DCU already polled for the CLI, so a
	#plain lookup here is enough and does not add a pointless wait to the failure path.
	$DCUCli = Get-DCUCliPath
	If (-not $DCUCli) {
		# Say what actually went wrong instead of just "not found". On a fresh image this is
		# almost always the .NET Desktop Runtime prerequisite.
		$Runtimes = @(Get-DotNetDesktopRuntimeVersion | ForEach-Object { $_.ToString() })
		$RuntimeText = If ($Runtimes) { $Runtimes -join ', ' } Else { 'none' }
		$Named = Get-NamedPrerequisiteRuntime
		$Detail = "Dell Command Update CLI not found after install attempts from: $($InstallSource), then the fallback source."
		$Detail += "`nInstalled .NET Desktop Runtimes (x64): $RuntimeText"
		If ($DCUAvailableVersion) { $Detail += "`nDCU version offered by ${InstallSource}: $DCUAvailableVersion" }
		If ($Named) { $Detail += "`nThe Dell installer asked for .NET Desktop Runtime $($Named.Major) build $($Named.MinimumBuild) or newer." }
		If (Test-Path -LiteralPath $ChocoLog) { $Detail += "`nChocolatey log: $ChocoLog" }
		$Detail += "`nIf a reboot is pending, reboot and run Update-DellPackages again."
		Write-Error $Detail
	} Else {
		Write-Host "Using Dell Command Update CLI at $DCUCli" -ForegroundColor Cyan
		$AdvancedDriverRestore = If ($EnableAdvancedDriverRestore) { 'enable' } Else { 'disable' }

		# A dcu-cli that fails to launch at all must not take the calling script down with it.
		Try {
			& $DCUCli /configure -autoSuspendBitLocker=enable "-advancedDriverRestore=$AdvancedDriverRestore" -maxretry=3 -delayDays=14 -scheduleAuto -updatesNotification=disable -scheduleAction=DownloadInstallAndNotify -installationDeferral=disable
			Write-DCUResult -Operation '/configure' -ExitCode $LASTEXITCODE
		} Catch {
			Write-Warning "dcu-cli /configure could not be run: $_"
		}

		Try {
			& $DCUCli /applyUpdates -reboot=disable -forceupdate=enable
			Write-DCUResult -Operation '/applyUpdates' -ExitCode $LASTEXITCODE
		} Catch {
			Write-Error "dcu-cli /applyUpdates could not be run: $_"
		}
	}

	Write-Host "`nEnd of Dell Updates"
}

Function Update-DellServer {
	Write-Host "Please note, this function needs to be periodically updated. See https://downloads.dell.com/omimswac/dsu/ for the latest DSU version."
	Write-Warning "Update-Everything will have a visible impact to any logged in users,`nas it will update drivers and potentially interrupt network connectivity.`nYou have 10 seconds to press CTRL+C to cancel this function."
	$delay = 10

	while ($delay -ge 0)
	{
	  Write-Host "$delay seconds left to cancel"
	  Start-Sleep 1
	  $delay --
	}
	$delay = $null

	$URL = "https://dl.dell.com/FOLDER14217017M/1/Systems-Management_Application_RXKJ5_WN64_2.2.0.1_A00.EXE"
	$File = "$ITFolder\Dell System Update 2.2.0.1_A00.exe"
	Function Get-DSUInstall {
		Write-Host "Dell System Update is not installed, attempting to install."
		Write-Host "Download the installer to $File"
		Invoke-ValidatedDownload -Uri $URL -OutFile $File
		Write-Host "Download is complete, integrity verified by Invoke-ValidatedDownload."
	}

	Function Install-DSU {
		Write-Host "Attempting to install the program."
		& $File /f /s /i | Wait-Process -ErrorAction SilentlyContinue
	}

	Write-Host "Dell System Updates"
	$Manufact = (Get-CimInstance -Class Win32_ComputerSystem).Manufacturer
	$OSVersion = (get-itemproperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name ProductName).ProductName
	If( $Manufact -NotLike "*Dell*")
	{
		Write-Host "This is not a Dell Computer"
		Pause
		Exit
	} Else {
		If ( $OSVersion -NotLike "*Server*") {
			Write-Host "This is not a Server."
			Pause
			Exit
		} Else {
			Write-Host "Checkin if DSU is installed"
			If ((Get-WmiObject win32_product | Where-Object -Property Name -Like "*Dell System Update*").Version -NotLike "2.2.0.1*") {
				Write-Host "Dell System Update is either not installed or not version 2.2.0.1"
				Get-DSUInstall
				Install-DSU
			} Else {
				Write-Host "DSU is already installed."
			}

			Write-Host "Installing Dell System Updates"
			& "C:\Program Files\Dell\DELL System Update\DSU.exe" /d /u /n
		}
	}
}

Function Update-DnsServerRootHints{
	<#
	.SYNOPSIS
		Downloads the latest root hints from Public Information Regarding Internet Domain Name Registration Services and sets them. Only works on Windows DNS servers. Useful for resolving the error "DNS: Root hint server X.X.X.X must respond to NS queries for the root zone."
	.LINK
		https://www.internic.net/domain/named.root
	.EXAMPLE
		Update-DnsServerRootHints
	#>
	If (Get-Service -DisplayName "DNS Server" -ErrorAction SilentlyContinue) {
		$url = "https://www.internic.net/domain/named.root"
		$latestRootHints = @{}

		# Download the contents of the URL
		Write-Host "Fetching latest root hints from www.internic.net..." -ForegroundColor Cyan
		$content = Invoke-WebRequest -Uri $url

		# Split the content into lines
		$lines = $content.Content.Split("`r`n") | Where-Object {$_ -notmatch ";|NS|AAAA"}

		# Process each line to extract root hints
		foreach ($line in $lines) {
			if (!($line -like ";*") -and $line.Trim() -ne "") {
				$values = $line.Split(" ", [System.StringSplitOptions]::RemoveEmptyEntries)
				if ($values.Count -ge 2) {
					$latestRootHints[$values[0]] = $values[-1]
				}
			}
		}

		# Get current root hints
		Write-Host "Retrieving current DNS root hints..." -ForegroundColor Cyan
		$currentRootHints = @{}
		$currentHints = Get-DNSServerRootHint
		foreach ($hint in $currentHints) {
			$nameServer = $hint.NameServer.RecordData.NameServer
			# Look through IP addresses for IPv4 addresses
			foreach ($ipRecord in $hint.IPAddress) {
				if ($ipRecord.RecordData.IPv4Address) {
					$ipAddress = $ipRecord.RecordData.IPv4Address.IPAddressToString
					if ($ipAddress) {
						$currentRootHints[$nameServer] = $ipAddress
						break  # Use the first IPv4 address
					}
				}
			}
		}

		# Create comparison table
		Write-Host "`nDNS Root Hints Comparison:" -ForegroundColor Yellow

		$comparisonTable = @()
		$changesNeeded = $false
		$upToDate = @()
		$needsUpdate = @()
		$missing = @()

		# Compare all root hints
		foreach ($server in ($latestRootHints.Keys | Sort-Object)) {
			$latestIP = $latestRootHints[$server]
			$currentIP = $currentRootHints[$server]

			$status = if ($currentIP -eq $latestIP) {
				$upToDate += $server
				"Up to date"
			} elseif ($null -eq $currentIP) {
				$changesNeeded = $true
				$missing += $server
				"Missing"
			} else {
				$changesNeeded = $true
				$needsUpdate += $server
				"Needs update"
			}

			$comparisonTable += [PSCustomObject]@{
				NameServer = $server
				CurrentIP = if ($currentIP) { $currentIP } else { "N/A" }
				LatestIP = $latestIP
				Status = $status
			}
		}

		# Display the comparison table using Format-Table
		$comparisonTable | Format-Table -AutoSize

		# Display summary with color coding
		Write-Host "Summary:" -ForegroundColor Yellow
		if ($upToDate.Count -gt 0) {
			Write-Host "  Up to date: $($upToDate.Count) root hint(s)" -ForegroundColor Green
		}
		if ($needsUpdate.Count -gt 0) {
			Write-Host "  Needs update: $($needsUpdate.Count) root hint(s) - $($needsUpdate -join ', ')" -ForegroundColor Yellow
		}
		if ($missing.Count -gt 0) {
			Write-Host "  Missing: $($missing.Count) root hint(s) - $($missing -join ', ')" -ForegroundColor Red
		}

		# Only make changes if needed
		if ($changesNeeded) {
			Write-Host "`nChanges detected. Updating DNS root hints..." -ForegroundColor Yellow
			$updatedCount = 0

			foreach ($entry in ($latestRootHints.GetEnumerator() | Sort-Object Name)) {
				$currentIP = $currentRootHints[$entry.Name]

				# Only update if different or missing
				if ($currentIP -ne $entry.Value) {
					# Remove old entry if it exists
					Remove-DnsServerRootHint -Force -NameServer ($entry.Name).ToLower() -ErrorAction SilentlyContinue

					# Add new entry
					Add-DnsServerRootHint -NameServer $entry.Name -IPAddress $entry.Value -Verbose
					$updatedCount++
				}
			}

			Write-Host "`nSuccessfully updated $updatedCount root hint(s)." -ForegroundColor Green
		} else {
			Write-Host "`nAll DNS root hints are already up to date. No changes needed." -ForegroundColor Green
		}

	} Else {
		Write-Warning "You can only run this command on a DNS server."
	}
}

Function Update-Edge {
	Write-Host "Updating Microsoft Edge"
	If (Get-Process MicrosoftEdge -ErrorAction SilentlyContinue) {Get-Process MicrosoftEdge | Stop-Process -Force}
	If (Get-Command winget -ErrorAction SilentlyContinue) {
		Invoke-WinGetInstall -Id Microsoft.Edge
	} Else {
		If (!(Get-Command choco -ErrorAction SilentlyContinue)) {Install-Choco}
		Choco upgrade microsoft-edge -y
	}
}

Function Update-Everything {
	Write-Warning "Update-Everything will have a visible impact to any logged in users,`nas it will update drivers and reboot the computer.`nYou have 10 seconds to press CTRL+C to cancel this function."
	$delay = 10

	while ($delay -ge 0)
	{
		Write-Host "$delay seconds left to cancel"
		Start-Sleep 1
		$delay --
	}
	$delay = $null
	If (Get-Command winget -ErrorAction SilentlyContinue) {
		Update-PSWinGetPackages
	} Else {
		If (Get-Command choco -ErrorAction SilentlyContinue) {choco upgrade all -y}
	}
	Update-Windows
	Update-OEMDrivers
	Update-Edge
	Update-NiniteApps
	Update-PWSH
	Update-PSWinGetPackages
	Restart-ComputerSafely -Force
}

# Update-ITFunctions is defined in LoadFunctions.txt using Sync-PWSHRepository
# (with Invoke-Git timeout protection, GIT_TERMINAL_PROMPT=0, and remote-branch fallback).
# Do NOT redefine it here - this module loads after the bootstrap and would shadow the better version.

Function Update-NiniteApps {
	<#
	.SYNOPSIS
		Uses NinitePro to immediately update all applications it is cabable of updating. The log will be at $ITFolder\NiniteReport.txt
	#>
	If (-not (Test-Path '$ITFolder\NinitePro.exe')) {Install-NinitePro}
	Write-Host "Install Ninite Apps, waiting for install to complete and logging the results."
		$NiniteCache = "\\adsaltoxl\data\Software\Ninite\NiniteDownloads"
		If(test-path $NiniteCache){
			& $ITFolder\NinitePro.exe /updateonly /cachepath $NiniteCache /silent '$ITFolder\NiniteReport.txt' | Wait-Process
		} ELSE {
			& $ITFolder\NinitePro.exe /updateonly /nocache /silent '$ITFolder\NiniteReport.txt' | Wait-Process
		}
	Get-Content '$ITFolder\NiniteReport.txt'
	Write-Host "End of Install Ninite Apps"
}

function Get-NTPOffset {
	<#
	.SYNOPSIS
		Queries an NTP server and returns time offset information without modifying the system clock.
	.DESCRIPTION
		Connects to an NTP server via UDP port 123, sends an NTP request, and calculates
		the time offset between the local system and the server. Returns a structured object
		with offset metrics. Does not call Set-Date.
	.PARAMETER Server
		The NTP server hostname or IP address to query.
	.PARAMETER TimeoutMs
		Socket send/receive timeout in milliseconds. Defaults to 5000.
	.EXAMPLE
		$result = Get-NTPOffset -Server 'north-america.pool.ntp.org'
		if ($result.Success) { Write-Host "Offset: $($result.OffsetMs)ms" }
	#>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)]
		[ValidateNotNullOrEmpty()]
		[string]$Server,

		[ValidateRange(500, 30000)]
		[int]$TimeoutMs = 5000
	)

	$Result = [PSCustomObject]@{
		Server     = $Server
		OffsetMs   = [double]0
		NTPTimeUtc = [datetime]::MinValue
		Success    = $false
		Error      = $null
	}

	$Socket = $null
	try {
		$StartOfEpoch = New-Object DateTime(1900,1,1,0,0,0,[DateTimeKind]::Utc)
		[Byte[]]$NtpData = ,0 * 48
		$NtpData[0] = 0x1B

		$Socket = New-Object Net.Sockets.Socket(
			[Net.Sockets.AddressFamily]::InterNetwork,
			[Net.Sockets.SocketType]::Dgram,
			[Net.Sockets.ProtocolType]::Udp)
		$Socket.SendTimeout    = $TimeoutMs
		$Socket.ReceiveTimeout = $TimeoutMs
		$Socket.Connect($Server, 123)

		$t1 = Get-Date
		[Void]$Socket.Send($NtpData)
		[Void]$Socket.Receive($NtpData)
		$t4 = Get-Date

		$IntPart  = [BitConverter]::ToUInt32($NtpData[43..40], 0)
		$FracPart = [BitConverter]::ToUInt32($NtpData[47..44], 0)
		$t3ms = $IntPart * 1000 + ($FracPart * 1000 / 0x100000000)

		$IntPart  = [BitConverter]::ToUInt32($NtpData[35..32], 0)
		$FracPart = [BitConverter]::ToUInt32($NtpData[39..36], 0)
		$t2ms = $IntPart * 1000 + ($FracPart * 1000 / 0x100000000)

		$t1ms = ([TimeZoneInfo]::ConvertTimeToUtc($t1) - $StartOfEpoch).TotalMilliseconds
		$t4ms = ([TimeZoneInfo]::ConvertTimeToUtc($t4) - $StartOfEpoch).TotalMilliseconds

		$Offset = (($t2ms - $t1ms) + ($t3ms - $t4ms)) / 2

		$Result.OffsetMs   = $Offset
		$Result.NTPTimeUtc = $StartOfEpoch.AddMilliseconds($t4ms + $Offset)
		$Result.Success    = $true
	} catch {
		$Result.Error = $_.Exception.Message
	} finally {
		if ($Socket) { try { $Socket.Dispose() } catch {} }
	}

	return $Result
}

Function Update-NTPDateTime {
	<#
	.SYNOPSIS
		Updates the system clock from an NTP server with sync diagnostics and optional scheduled task.
	.DESCRIPTION
		Queries a Network Time Protocol server to get the current accurate time and sets the
		local system clock. Before updating, performs a diagnostic comparison between the
		machine's currently configured Windows Time source and the specified NTP server to
		detect sync discrepancies (e.g., a domain controller that has drifted from the
		internet NTP pool).

		Optionally registers a self-contained Windows scheduled task for persistent,
		recurring NTP synchronization without requiring the MauleTech PWSH module.
	.PARAMETER NTPServer
		The NTP server to query. Defaults to 'north-america.pool.ntp.org'.
	.PARAMETER RegisterScheduledTask
		Creates a Windows scheduled task ('MauleTech-NTPSync') that runs the NTP sync at
		boot and on a recurring interval. The task is self-contained and does not require
		the MauleTech PWSH module.
	.PARAMETER UnregisterScheduledTask
		Removes the MauleTech-NTPSync scheduled task if it exists.
	.PARAMETER SyncIntervalHours
		The interval in hours between NTP syncs when using -RegisterScheduledTask.
		Defaults to 12. Valid range: 1-168 (one week).
	.PARAMETER SkipDiagnostics
		Skip the Windows Time source comparison diagnostic step.
	.EXAMPLE
		Update-NTPDateTime
		Syncs the clock with the default NTP server and shows diagnostics.
	.EXAMPLE
		Update-NTPDateTime -NTPServer 'time.nist.gov'
		Syncs the clock with a specific NTP server.
	.EXAMPLE
		Update-NTPDateTime -RegisterScheduledTask
		Creates a scheduled task that syncs NTP at boot and every 12 hours.
	.EXAMPLE
		Update-NTPDateTime -RegisterScheduledTask -SyncIntervalHours 6 -NTPServer 'time.nist.gov'
		Creates a scheduled task with a custom interval and NTP server.
	.EXAMPLE
		Update-NTPDateTime -UnregisterScheduledTask
		Removes the MauleTech-NTPSync scheduled task.
	.EXAMPLE
		Update-NTPDateTime -SkipDiagnostics
		Syncs the clock without comparing against the configured Windows Time source.
	.NOTES
		Requires Administrator privileges to set the system clock or manage scheduled tasks.
	#>
	[CmdletBinding(DefaultParameterSetName = 'Sync')]
	param(
		[Parameter(ParameterSetName = 'Sync')]
		[Parameter(ParameterSetName = 'Register')]
		[ValidateNotNullOrEmpty()]
		[string]$NTPServer = 'north-america.pool.ntp.org',

		[Parameter(Mandatory, ParameterSetName = 'Register')]
		[switch]$RegisterScheduledTask,

		[Parameter(Mandatory, ParameterSetName = 'Unregister')]
		[switch]$UnregisterScheduledTask,

		[Parameter(ParameterSetName = 'Register')]
		[ValidateRange(1, 168)]
		[int]$SyncIntervalHours = 12,

		[Parameter(ParameterSetName = 'Sync')]
		[switch]$SkipDiagnostics
	)

	$TaskName = 'MauleTech-NTPSync'

	# All parameter sets require admin (Set-Date, Register-ScheduledTask, Unregister-ScheduledTask)
	$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
		[Security.Principal.WindowsBuiltInRole]::Administrator)
	if (-not $isAdmin) {
		Write-Host "Administrator privileges are required." -ForegroundColor Red
		return
	}

	#region Unregister Scheduled Task
	if ($PSCmdlet.ParameterSetName -eq 'Unregister') {
		$existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
		if ($existingTask) {
			try {
				Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
				Write-Host "Scheduled task '$TaskName' has been removed." -ForegroundColor Green
			} catch {
				Write-Host "Failed to remove scheduled task: $($_.Exception.Message)" -ForegroundColor Red
			}
		} else {
			Write-Host "Scheduled task '$TaskName' does not exist." -ForegroundColor Yellow
		}
		return
	}
	#endregion

	#region Register Scheduled Task
	if ($PSCmdlet.ParameterSetName -eq 'Register') {
		# Validate NTP server name to prevent injection in the encoded command
		if ($NTPServer -notmatch '^[a-zA-Z0-9._-]+$') {
			Write-Host "Invalid NTP server name: $NTPServer" -ForegroundColor Red
			return
		}

		# Build self-contained NTP sync script (no external dependencies)
		# NTPServer was already validated against ^[a-zA-Z0-9._-]+$ above
		$SyncScript = "`$Server = '$NTPServer'" + "`n" +
			'$StartOfEpoch = New-Object DateTime(1900,1,1,0,0,0,[DateTimeKind]::Utc)' + "`n" +
			'[Byte[]]$NtpData = ,0 * 48' + "`n" +
			'$NtpData[0] = 0x1B' + "`n" +
			'$Socket = $null' + "`n" +
			'try {' + "`n" +
			'    $Socket = New-Object Net.Sockets.Socket(' + "`n" +
			'        [Net.Sockets.AddressFamily]::InterNetwork,' + "`n" +
			'        [Net.Sockets.SocketType]::Dgram,' + "`n" +
			'        [Net.Sockets.ProtocolType]::Udp)' + "`n" +
			'    $Socket.SendTimeout    = 10000' + "`n" +
			'    $Socket.ReceiveTimeout = 10000' + "`n" +
			'    $Socket.Connect($Server, 123)' + "`n" +
			'    $t1 = Get-Date' + "`n" +
			'    [Void]$Socket.Send($NtpData)' + "`n" +
			'    [Void]$Socket.Receive($NtpData)' + "`n" +
			'    $t4 = Get-Date' + "`n" +
			'    $IntPart  = [BitConverter]::ToUInt32($NtpData[43..40], 0)' + "`n" +
			'    $FracPart = [BitConverter]::ToUInt32($NtpData[47..44], 0)' + "`n" +
			'    $t3ms = $IntPart * 1000 + ($FracPart * 1000 / 0x100000000)' + "`n" +
			'    $IntPart  = [BitConverter]::ToUInt32($NtpData[35..32], 0)' + "`n" +
			'    $FracPart = [BitConverter]::ToUInt32($NtpData[39..36], 0)' + "`n" +
			'    $t2ms = $IntPart * 1000 + ($FracPart * 1000 / 0x100000000)' + "`n" +
			'    $t1ms = ([TimeZoneInfo]::ConvertTimeToUtc($t1) - $StartOfEpoch).TotalMilliseconds' + "`n" +
			'    $t4ms = ([TimeZoneInfo]::ConvertTimeToUtc($t4) - $StartOfEpoch).TotalMilliseconds' + "`n" +
			'    $Offset = (($t2ms - $t1ms) + ($t3ms - $t4ms)) / 2' + "`n" +
			'    if ([Math]::Abs($Offset) -gt 1000) {' + "`n" +
			'        Set-Date ($StartOfEpoch.AddMilliseconds($t4ms + $Offset).ToLocalTime())' + "`n" +
			'    }' + "`n" +
			'} catch {' + "`n" +
			'} finally {' + "`n" +
			'    if ($Socket) { try { $Socket.Dispose() } catch {} }' + "`n" +
			'}'

		# Check for existing task
		$existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
		if ($existingTask) {
			Write-Host "Scheduled task '$TaskName' already exists -- replacing it." -ForegroundColor Yellow
			try {
				Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
			} catch {
				Write-Host "Failed to remove existing task: $($_.Exception.Message)" -ForegroundColor Red
				return
			}
		}

		$encodedCmd = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($SyncScript))
		$Action = New-ScheduledTaskAction -Execute 'powershell.exe' `
			-Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $encodedCmd"

		# Two triggers: at startup and repeating every N hours
		$TriggerBoot   = New-ScheduledTaskTrigger -AtStartup
		$TriggerRepeat = New-ScheduledTaskTrigger -Once -At (Get-Date) `
			-RepetitionInterval (New-TimeSpan -Hours $SyncIntervalHours)

		$Settings = New-ScheduledTaskSettingsSet `
			-AllowStartIfOnBatteries `
			-DontStopIfGoingOnBatteries `
			-StartWhenAvailable `
			-ExecutionTimeLimit (New-TimeSpan -Minutes 5)
		$Principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest

		try {
			Register-ScheduledTask -TaskName $TaskName `
				-Action $Action `
				-Trigger @($TriggerBoot, $TriggerRepeat) `
				-Settings $Settings `
				-Principal $Principal `
				-Description "MauleTech NTP time sync -- syncs clock with $NTPServer" `
				-ErrorAction Stop | Out-Null

			# Set repetition duration to indefinite (cannot be done via New-ScheduledTaskTrigger)
			$task = Get-ScheduledTask -TaskName $TaskName
			$task.Triggers[1].Repetition.Duration = ''
			$task | Set-ScheduledTask | Out-Null

			Write-Host "Scheduled task '$TaskName' created successfully." -ForegroundColor Green
			Write-Host "  NTP Server: $NTPServer" -ForegroundColor Cyan
			Write-Host "  Triggers:   At startup + every $SyncIntervalHours hour(s)" -ForegroundColor Cyan
			Write-Host "  To remove:  Update-NTPDateTime -UnregisterScheduledTask" -ForegroundColor Cyan
		} catch {
			Write-Host "Failed to create scheduled task: $($_.Exception.Message)" -ForegroundColor Red
		}
		return
	}
	#endregion

	#region Sync -- NTP Diagnostics
	$ntpQuery = $null
	$SyncThresholdMs = 2000

	if (-not $SkipDiagnostics) {
		$ConfiguredSource = $null
		try {
			$w32tmOutput = & w32tm /query /source 2>&1
			if ($LASTEXITCODE -eq 0 -and "$w32tmOutput" -notmatch 'error') {
				$ConfiguredSource = ("$w32tmOutput").Trim()
			}
		} catch {}

		# Detect domain membership and VM status
		$computerSystem = $null
		try { $computerSystem = Get-WmiObject Win32_ComputerSystem -ErrorAction Stop } catch {}
		$isDomainJoined = $computerSystem -and $computerSystem.PartOfDomain
		$domainName     = if ($isDomainJoined) { $computerSystem.Domain } else { $null }
		$vmicRunning    = (Get-Service 'vmictimesync' -ErrorAction SilentlyContinue).Status -eq 'Running'

		# Cache PDC and NTP results so each is queried at most once
		$pdcHost = $null
		if ($isDomainJoined) {
			try {
				$pdcHost = ([System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()).PdcRoleOwner.Name
			} catch {}
		}
		$ntpQuery  = Get-NTPOffset -Server $NTPServer -TimeoutMs 5000
		$pdcResult = if ($pdcHost) { Get-NTPOffset -Server $pdcHost -TimeoutMs 5000 } else { $null }

		# Helper: compare two NTP results and write output
		function Write-NTPComparison {
			param($ResultA, $NameA, $ResultB, $NameB, [string]$DriftWarning)
			if ($ResultA.Success -and $ResultB.Success) {
				$discrepancyMs  = [Math]::Abs(($ResultA.NTPTimeUtc - $ResultB.NTPTimeUtc).TotalMilliseconds)
				$discrepancySec = [Math]::Round($discrepancyMs / 1000, 2)
				if ($discrepancyMs -gt $SyncThresholdMs) {
					Write-Host "WARNING: '$NameA' is $discrepancySec seconds out of sync with '$NameB'." -ForegroundColor Yellow
					if ($DriftWarning) { Write-Host $DriftWarning -ForegroundColor Yellow }
				} else {
					Write-Host "'$NameA' is in sync with '$NameB' (discrepancy: ${discrepancySec}s)." -ForegroundColor Green
				}
			} else {
				if (-not $ResultA.Success) {
					Write-Host "Could not query '$NameA': $($ResultA.Error)" -ForegroundColor Yellow
				}
				if (-not $ResultB.Success) {
					Write-Host "Could not query '$NameB': $($ResultB.Error)" -ForegroundColor Yellow
				}
			}
		}

		Write-Host "`n=== NTP Sync Diagnostics ===" -ForegroundColor Cyan

		if ($isDomainJoined) {
			Write-Host "Machine is domain-joined: $domainName" -ForegroundColor Cyan
		}
		if ($vmicRunning) {
			Write-Host "Hyper-V Time Synchronization service is running (VM guest)." -ForegroundColor Cyan
		}

		if (-not $ConfiguredSource) {
			Write-Host "Could not query Windows Time source (W32Time service may not be running)." -ForegroundColor Yellow
			if ($isDomainJoined) {
				Write-Host "This machine is domain-joined but W32Time is not responding." -ForegroundColor Yellow
				Write-Host "It should be syncing time from a domain controller." -ForegroundColor Yellow
				if ($pdcHost) {
					Write-Host "PDC emulator: $pdcHost" -ForegroundColor Cyan
					Write-NTPComparison $pdcResult $pdcHost $ntpQuery $NTPServer `
						'The domain controller itself appears to have drifted.'
				}
			}
		} elseif ($ConfiguredSource -eq 'VM IC Time Synchronization Provider') {
			Write-Host "Windows Time source: $ConfiguredSource" -ForegroundColor Cyan
			Write-Host "This machine is syncing time from its Hyper-V host." -ForegroundColor Cyan

			Write-Host "Comparing system time against '$NTPServer' to check for host drift..." -ForegroundColor Cyan
			if ($ntpQuery.Success) {
				$driftMs  = [Math]::Abs($ntpQuery.OffsetMs)
				$driftSec = [Math]::Round($driftMs / 1000, 2)
				if ($driftMs -gt $SyncThresholdMs) {
					Write-Host "WARNING: System clock is $driftSec seconds offset from '$NTPServer'." -ForegroundColor Yellow
					Write-Host "The Hyper-V host may be providing inaccurate time." -ForegroundColor Yellow
				} else {
					Write-Host "System clock is in sync with '$NTPServer' (offset: ${driftSec}s)." -ForegroundColor Green
				}
			} else {
				Write-Host "Could not query NTP server '$NTPServer': $($ntpQuery.Error)" -ForegroundColor Yellow
			}

			if ($pdcHost -and $pdcResult -and $ntpQuery.Success) {
				Write-NTPComparison $pdcResult $pdcHost $ntpQuery $NTPServer
			}
		} elseif ($ConfiguredSource -match '^(Local CMOS Clock|Free-running System Clock)$') {
			Write-Host "Windows Time source: $ConfiguredSource" -ForegroundColor Cyan

			if ($isDomainJoined) {
				Write-Host "WARNING: This machine is domain-joined ($domainName) but is NOT syncing time from a domain controller." -ForegroundColor Yellow
				Write-Host "The Windows Time service may not be configured correctly." -ForegroundColor Yellow

				if ($pdcHost) {
					Write-Host "PDC emulator: $pdcHost" -ForegroundColor Cyan
					Write-NTPComparison $pdcResult $pdcHost $ntpQuery $NTPServer `
						'The domain controller itself appears to have drifted.'
					if ($pdcResult.Success -and $ntpQuery.Success) {
						$discrepancyMs = [Math]::Abs(($pdcResult.NTPTimeUtc - $ntpQuery.NTPTimeUtc).TotalMilliseconds)
						if ($discrepancyMs -le $SyncThresholdMs) {
							Write-Host "The issue is that this machine is not configured to sync from the DC." -ForegroundColor Yellow
						}
					}
				} else {
					Write-Host "Could not discover the PDC emulator for $domainName." -ForegroundColor Yellow
				}
			} elseif ($vmicRunning) {
				Write-Host "Hyper-V Time Sync service is running but W32Time is using Local CMOS Clock." -ForegroundColor Yellow
				Write-Host "VM may be configured to not sync time from the host." -ForegroundColor Yellow
			} else {
				Write-Host "No network time source is configured -- this machine is not using NTP." -ForegroundColor Yellow
			}
		} elseif ($ConfiguredSource -eq $NTPServer -or $ConfiguredSource -match "^$([regex]::Escape($NTPServer)),") {
			Write-Host "Windows Time source: $ConfiguredSource" -ForegroundColor Cyan
			Write-Host "Configured source matches the specified NTP server." -ForegroundColor Green
		} else {
			Write-Host "Configured Windows Time source: $ConfiguredSource" -ForegroundColor Cyan
			Write-Host "Specified NTP server:           $NTPServer" -ForegroundColor Cyan

			$sourceResult = Get-NTPOffset -Server $ConfiguredSource -TimeoutMs 5000
			Write-NTPComparison $sourceResult $ConfiguredSource $ntpQuery $NTPServer `
				'This may indicate your time source (e.g., a domain controller) has drifted.'
		}
		Write-Host ""
	}
	#endregion

	#region Sync -- Set Clock
	Write-Host "Current system date/time is:"
	Write-Host (Get-Date).DateTime

	# Reuse the NTP query from diagnostics if available, otherwise query now
	if (-not $ntpQuery) {
		$ntpQuery = Get-NTPOffset -Server $NTPServer -TimeoutMs 5000
	}
	if (-not $ntpQuery.Success) {
		Write-Host "Failed to query NTP server '$NTPServer': $($ntpQuery.Error)" -ForegroundColor Red
		return
	}

	[String]$NTPDateTime = $ntpQuery.NTPTimeUtc.ToLocalTime()
	$newTime = Set-Date $NTPDateTime
	Write-Host "`nSystem date/time has been set to: $($newTime.DateTime)"

	if ([Math]::Abs($ntpQuery.OffsetMs) -gt 10000) {
		Write-Host "There was an offset of $([Math]::Round($ntpQuery.OffsetMs / 1000, 2)) seconds." -ForegroundColor Yellow
	} else {
		Write-Host "The offset was negligible." -ForegroundColor Green
	}
	#endregion
}

Function Update-O365Apps {
	$global:O365CurrentCdn = ""
	If (-not (Test-Path 'C:\Program Files\Common Files\Microsoft Shared\ClickToRun\OfficeC2RClient.exe')) {
		Write-Host "Office 365 Click2Run is not installed. This script does not apply."
	} Else {
		$Apps = @('Excel','Outlook','WinWord','PowerPoint','MsAccess','MSPub','OneNote')
		$OpenApps = @('')
		$Apps | ForEach-Object {
			If (Get-Process $_ -ErrorAction SilentlyContinue) {
				$OpenApps = $OpenApps += $_
			}
		}

		If ($OpenApps) {
			Write-Host "Aborting update, the following Office Apps are open:"
			$OpenApps | Format-List | Out-String
			Write-Host "Please close these programs and try again."
			} Else {
			Function Get-Office365Version {
				$O365CurrentVer = ""
				$O365CurrentCdn = ""
				$O365CurrentPol = ""
				$O365CurrentVer = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration" -ErrorAction SilentlyContinue).VersionToReport
				$O365CurrentCdn = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration" -ErrorAction SilentlyContinue).CDNBaseUrl
				$O365CurrentPol = (Get-ItemProperty -Path "HKLM:\SOFTWARE\policies\microsoft\office\16.0\common\officeupdate" -ErrorAction SilentlyContinue).updatebranch
				if ($O365CurrentVer.Length -eq 0) {
					Write-Host "Office 365 (C2R) is not installed on this PC."
				} else {
					Write-Host "Office 365 (C2R) Current Version: "$O365CurrentVer
					switch ($O365CurrentCdn) {
						"http://officecdn.microsoft.com/pr/492350f6-3a01-4f97-b9c0-c7c6ddf67d60" {$O365CurrentCdn = "Monthly Channel"}
						"http://officecdn.microsoft.com/pr/7ffbc6bf-bc32-4f92-8982-f9dd17fd3114" {$O365CurrentCdn = "Semi-Annual Channel"}
						"http://officecdn.microsoft.com/pr/b8f9b850-328d-4355-9145-c59439a0c4cf" {$O365CurrentCdn = "Semi-Annual Channel (Targeted)"}
					}
					Write-Host "Office 365 Update Channel (Local Setting): "$O365CurrentCdn
					if ($O365CurrentPol.length -eq 0) {
						$O365CurrentPol = "None"
					} else {
						switch ($O365CurrentPol) {
							"Current" {$O365CurrentPol = "Monthly Channel"}
							"Deferred" {$O365CurrentPol = "Semi-Annual Channel"}
							"FirstReleaseDeferred" {$O365CurrentPol = "Semi-Annual Channel (Targeted)l"}
						}
					}
					Write-Host "Office 365 Update Channel (Policy Setting): "$O365CurrentPol
					Write-Host "`n"
				}
			}

			Function Wait-UpdateStop {
				param
				(
					[Parameter(Mandatory=$False)]
					[string]$Process
				)

				Function Get-SpecificProcess {
					Get-Process OfficeClickToRun -ErrorAction SilentlyContinue | Where-Object -Property Path -Like "*Microsoft Shared\ClickToRun\Updates\*"
				}

				$Timeout = 190 ## seconds
				Try {
					$timer = [Diagnostics.Stopwatch]::StartNew()
					while (($timer.Elapsed.TotalSeconds -lt $Timeout) -and (-not (Get-SpecificProcess))) {
						Start-Sleep -Seconds 2
						$totalSecs = [math]::Round($timer.Elapsed.TotalSeconds, 0)
						Write-Verbose -Message "Still waiting for action to complete after [$totalSecs] seconds..."
					}
					$timer.Stop()
					if ($timer.Elapsed.TotalSeconds -gt $Timeout) {
						Write-Host "Office update either failed or is already up to date"
					} else {
						Do {
							If (!(Get-SpecificProcess)) {
								   Write-Host "Waiting for $Process to Start"
								   Start-Sleep -Seconds 2
							} Else {
							   Write-Host "$Process has Started"
							   While (Get-SpecificProcess) {
										[String]$CPU = (Get-SpecificProcess).CPU
										If ($CPU.Length -gt 4) {$CPU = $CPU.substring(0,4)}
										Write-Host -NoNewLine "`rWaiting for $Process to stop. CPU time = $CPU"
										Start-Sleep -Seconds 5
							   }
							   Write-Host "`n`n$Process Stopped" ; $Status = 'Done'
							}
						} Until ($Status)
					}
				} Catch {
					Write-Error -Message $_.Exception.Message
				}
			}

			Get-Office365Version

			If (!($O365CurrentCdn -like "*monthlty*")) {
				Write-Host "Setting update channel to monthly"
				& "C:\Program Files\Common Files\Microsoft Shared\ClickToRun\OfficeC2RClient.exe" /changesetting Channel=Current
			}

			Write-Host "Updating Office, please wait 120 seconds to see further progress."
				& "C:\Program Files\Common Files\Microsoft Shared\ClickToRun\OfficeC2RClient.exe" /update user updatepromptuser=false forceappshutdown=true displaylevel=false
				Restart-Service -Name "ClickToRunSvc" -Force -ErrorAction SilentlyContinue
				Wait-UpdateStop OfficeClickToRun

				Write-Host "`n"

			Get-Office365Version
		}
	}
}

Function Update-OEMDrivers {
	<#
	.SYNOPSIS
		Detects computer manufacturer and runs appropriate driver/firmware/BIOS update utility.
	.DESCRIPTION
		Automatically detects the computer manufacturer and runs the appropriate update utility:
		- Dell/Alienware: Uses Update-DellPackages (Dell Command Update)
		- HP: Uses OSD module's Invoke-HPIA (HP Image Assistant)
		- Lenovo: Uses OSD module's Lenovo System Updater
		Attempts to suppress reboots where possible.
	.PARAMETER NoReboot
		Suppress automatic reboots after updates (where supported by the utility). This parameter is for future use; current implementation already suppresses reboots.
	.EXAMPLE
		Update-OEMDrivers
		Detects manufacturer and updates drivers/firmware/BIOS
	.EXAMPLE
		Update-OEMDrivers -NoReboot
		Updates drivers/firmware/BIOS without rebooting
	.LINK
		https://github.com/OSDeploy/OSD
	.NOTES
		Requires: Administrator privileges, Internet access
	#>
	[CmdletBinding()]
	Param(
		[Parameter()]
		[switch]$NoReboot
	)

	Write-Host "`n=== OEM Driver/Firmware/BIOS Update ===" -ForegroundColor Cyan

	# Detect manufacturer
	$Manufacturer = (Get-CimInstance -Class Win32_ComputerSystem).Manufacturer
	Write-Host "Detected Manufacturer: $Manufacturer" -ForegroundColor Yellow

	# Dell/Alienware Detection
	If ($Manufacturer -match "Dell" -or $Manufacturer -match "Alienware") {
		Write-Host "`nUsing Dell Command Update via Update-DellPackages..." -ForegroundColor Green
		# -EnableAdvancedDriverRestore is passed explicitly now that the switch actually drives
		# the dcu-cli -advancedDriverRestore setting; this keeps the behaviour this call site
		# has always had, where advanced driver restore was enabled unconditionally.
		Update-DellPackages -EnableAdvancedDriverRestore
		Write-Host "`nDell updates completed." -ForegroundColor Green
		return
	}

	# For non-Dell manufacturers, use OSD module
	Write-Host "`nUsing OSD module for manufacturer-specific updates..." -ForegroundColor Yellow

	# Check if OSD module is installed
	If (-not (Get-Module -ListAvailable -Name OSD)) {
		Write-Host "OSD module not found. Installing from PowerShell Gallery..." -ForegroundColor Yellow
		Try {
			Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -ErrorAction SilentlyContinue
			Set-PSRepository -Name PSGallery -InstallationPolicy Trusted -ErrorAction SilentlyContinue
			Install-Module -Name OSD -Force -AllowClobber -Scope CurrentUser
			Write-Host "OSD module installed successfully." -ForegroundColor Green
		} Catch {
			Write-Error "Failed to install OSD module: $_"
			Write-Host "Please install manually: Install-Module -Name OSD" -ForegroundColor Red
			return
		}
	}

	# Import OSD module
	Try {
		Import-Module OSD -Force -ErrorAction Stop
		Write-Host "OSD module loaded successfully." -ForegroundColor Green
	} Catch {
		Write-Error "Failed to import OSD module: $_"
		return
	}

	# HP Detection
	If ($Manufacturer -match "HP" -or $Manufacturer -match "Hewlett") {
		Write-Host "`nHP system detected. Running HP Image Assistant..." -ForegroundColor Green
		Try {
			# Check if HP device is supported
			If (Get-Command Test-HPIASupport -ErrorAction SilentlyContinue) {
				$HPSupported = Test-HPIASupport
				If (-not $HPSupported) {
					Write-Warning "This HP device may not be fully supported by HP Image Assistant."
				}
			}

			# Run HPIA for drivers, firmware, and BIOS
			# Operation: DownloadSoftPaqs to download and install
			# Category: Drivers, Firmware, BIOS
			# Action: Install to apply updates
			# SilentMode: Suppress UI prompts
			Write-Host "Installing HP Image Assistant and scanning for updates..." -ForegroundColor Cyan
			Write-Host "This may take several minutes..." -ForegroundColor Yellow

			Invoke-HPIA -Operation DownloadSoftPaqs `
						-Category @("Drivers", "Firmware", "BIOS") `
						-Selection All `
						-Action Install `
						-SilentMode `
						-NoninteractiveMode

			Write-Host "`nHP updates completed." -ForegroundColor Green

			# Note: HPIA sets script-level variables for reboot status
			# But since we're in a function, we'll just inform the user
			Write-Host "Note: Some updates may require a system reboot to complete." -ForegroundColor Yellow

		} Catch {
			Write-Error "HP Image Assistant failed: $_"
			Write-Host "You may need to run Windows Update manually or use HP Support Assistant." -ForegroundColor Yellow
		}
		return
	}

	# Lenovo Detection
	If ($Manufacturer -match "Lenovo") {
		Write-Host "`nLenovo system detected. Running Lenovo System Updater..." -ForegroundColor Green
		Try {
			# Install Lenovo System Updater if not present
			Write-Host "Checking for Lenovo System Updater..." -ForegroundColor Cyan

			If (Get-Command Install-LenovoSystemUpdater -ErrorAction SilentlyContinue) {
				Install-LenovoSystemUpdater
			}

			# Run Lenovo System Updater (includes -noreboot flag)
			Write-Host "Running Lenovo System Updater..." -ForegroundColor Cyan
			Write-Host "This may take several minutes..." -ForegroundColor Yellow

			If (Get-Command Invoke-LenovoSystemUpdater -ErrorAction SilentlyContinue) {
				Invoke-LenovoSystemUpdater
			} Else {
				Write-Warning "Invoke-LenovoSystemUpdater command not found in OSD module."
				Write-Host "Attempting alternative Lenovo update method..." -ForegroundColor Yellow

				# Try using Install-LenovoApps as fallback
				If (Get-Command Install-LenovoApps -ErrorAction SilentlyContinue) {
					Install-LenovoApps
				} Else {
					Throw "No Lenovo update functions available in OSD module."
				}
			}

			Write-Host "`nLenovo updates completed." -ForegroundColor Green
			Write-Host "Note: Some updates may require a system reboot to complete." -ForegroundColor Yellow

		} Catch {
			Write-Error "Lenovo System Updater failed: $_"
			Write-Host "You may need to run Windows Update manually or use Lenovo Vantage." -ForegroundColor Yellow
		}
		return
	}

	# Unsupported manufacturer
	Write-Warning "`nManufacturer '$Manufacturer' is not currently supported by this function."
	Write-Host "Supported manufacturers:" -ForegroundColor Yellow
	Write-Host "  - Dell / Alienware" -ForegroundColor Cyan
	Write-Host "  - HP / Hewlett-Packard" -ForegroundColor Cyan
	Write-Host "  - Lenovo" -ForegroundColor Cyan
	Write-Host "`nFor other manufacturers, please use:" -ForegroundColor Yellow
	Write-Host "  - Windows Update (Update-Windows)" -ForegroundColor Cyan
	Write-Host "  - Manufacturer-specific update tools" -ForegroundColor Cyan
}

Function Update-PowerShellModule {
	param (
		[Parameter(Mandatory=$true)]
		[string]$ModuleName
	)

	# Get the currently installed version of the module - handle multiple versions
	$InstalledModules = Get-Module -ListAvailable -Name $ModuleName
	if ($InstalledModules) {
		# If multiple versions exist, get the highest one
		if ($InstalledModules -is [array]) {
			$ModVer = ($InstalledModules | Sort-Object Version -Descending)[0].Version
		} else {
			# Single module
			$ModVer = $InstalledModules.Version
		}

		# Try to find the module in PSGallery
		try {
			$AvailableModule = Find-Module $ModuleName -Repository PSGallery -ErrorAction Stop
			$AvailableModVer = $AvailableModule.Version

			# Compare versions and proceed with update if needed
			if ($ModVer -ne $AvailableModVer) {
				# Inform user about the available update
				Write-Host "$ModuleName has an update from $ModVer to $AvailableModVer.`nInstalling the update."

				# Set PSGallery as trusted repository
				Set-PSRepository -Name PSGallery -InstallationPolicy Trusted

				# Ensure NuGet package provider is installed
				if (!(Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)) {
					Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope CurrentUser
				}

				# Remove the module from current session if loaded
				Remove-Module -Name $ModuleName -Force -ErrorAction SilentlyContinue

				# Uninstall all existing versions of the module
				Uninstall-Module -Name $ModuleName -AllVersions -Force -ErrorAction SilentlyContinue

				# Check if module files still exist and remove them forcefully if necessary
				$RemainingModules = Get-Module -Name $ModuleName -ListAvailable
				if ($RemainingModules) {
					foreach ($Module in $RemainingModules) {
						$ModPath = $Module.ModuleBase

						# Check if Remove-PathForcefully is available
						if (Get-Command -Name Remove-PathForcefully -ErrorAction SilentlyContinue) {
							Remove-PathForcefully -Path $ModPath
						} else {
							# Fallback if Remove-PathForcefully is not available
							try {
								Remove-Item -Path $ModPath -Recurse -Force -ErrorAction Stop
							} catch {
								Write-Warning "Could not remove module path $ModPath. You may need to remove it manually."

								# Create command line arguments for forceful removal
								$ArgumentList = '/C "taskkill /IM powershell.exe /F & rd /s /q "' + $ModPath + '" & start powershell -NoExit -ExecutionPolicy Bypass'

								# Use cmd to force removal
								Start-Process "cmd.exe" -ArgumentList $ArgumentList

								# Exit the function as we've launched a new PowerShell session
								return
							}
						}
					}
				}

				# Install the latest version of the module
				Install-Module -Name $ModuleName -AllowClobber -Force -Scope CurrentUser
			} else {
				# Inform user if module is already up to date
				Write-Host "$ModuleName is already up to date at version $AvailableModVer."
			}
		} catch {
			Write-Error "Failed to find module $ModuleName in PSGallery. Error: $_"
		}
	} else {
		Write-Host "Module $ModuleName is not currently installed. Installing from PSGallery..."

		# Set PSGallery as trusted repository
		Set-PSRepository -Name PSGallery -InstallationPolicy Trusted

		# Ensure NuGet package provider is installed
		if (!(Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)) {
			Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope CurrentUser
		}

		# Install the module
		Install-Module -Name $ModuleName -AllowClobber -Force -Scope CurrentUser
	}
}

Function Update-PowershellModules {
	<#
	.SYNOPSIS
		Installs or updates PSReadLine, PowerShellGet and AdvancedHistory, then updates all installed modules.
	.DESCRIPTION
		Ensures the NuGet provider is present and PSGallery is trusted, reinstalls the core console
		modules from PSGallery, and runs Update-Module.
		Modules already loaded in this session are installed side by side and are NOT unloaded or
		force-reimported: reloading PSReadLine while it is reading console input can break the prompt.
		Open a new PowerShell window to use the updated versions of those modules.
	.EXAMPLE
		Update-PowershellModules
	#>
	[CmdletBinding()]
	param()

	Set-ExecutionPolicy RemoteSigned -Scope Process -Force
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
	$Providers = (Get-PackageProvider).Name
	If ($Providers -NotContains "Nuget") {
		Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -ErrorAction SilentlyContinue
	}
	Set-PSRepository -Name PSGallery -InstallationPolicy Trusted -ErrorAction SilentlyContinue
	$ModulesToInstall = @("PSReadline","PowerShellGet","AdvancedHistory")
	$LoadedModules = @()
	$ModulesToInstall | ForEach-Object {
		$Mod = $_
		Write-Host "Processing $Mod"
		If (Get-Module -Name $Mod) {
			# Loaded modules cannot be uninstalled and must not be unloaded from the live session
			Write-Verbose "$Mod is loaded in this session, installing the latest version side by side"
			$LoadedModules += $Mod
		} ElseIf (Get-Module -Name $Mod -ListAvailable) {
			Uninstall-Module $Mod -Force -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
		}
		Install-Module -Name $Mod -Scope AllUsers -Force -AllowClobber -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
		If ($LoadedModules -NotContains $Mod) {
			Import-Module -Name $Mod -WarningAction SilentlyContinue
		}
		Clear-Variable -Name Mod -Force
	}
	Write-Host "Updating all modules"
	Try {
		Update-Module -Scope AllUsers -Force -WarningAction SilentlyContinue
	} Catch {
		Update-Module -Force -WarningAction SilentlyContinue
	}
	# -PredictionSource does not exist in PSReadLine 2.0.x, the version that ships with Windows PowerShell 5.1
	$SetOption = Get-Command Set-PSReadLineOption -ErrorAction SilentlyContinue
	If ($SetOption -and $SetOption.Parameters.ContainsKey('PredictionSource')) {
		Write-Host "Setting Prediction Source"
		ForEach ($Source in 'HistoryAndPlugin', 'History', 'None') {
			Try { Set-PSReadLineOption -PredictionSource $Source -ErrorAction Stop; Break } Catch {}
		}
	}
	If ($LoadedModules) {
		Write-Host "Updated modules already loaded in this session: $($LoadedModules -join ', ')." -ForegroundColor Yellow
		Write-Host "Open a new PowerShell window to use the new versions." -ForegroundColor Yellow
	}
	Get-Module | Select-Object Name, Version, Description
}

Function Update-ProtectedConfigFile {
	<#
	.SYNOPSIS
	Decrypts a protected config file, opens it for editing, then re-encrypts it.
	.DESCRIPTION
	Streamlines editing a file encrypted with Protect-ConfigFile. The encrypted
	content is read from a local .enc file or downloaded from a URL, decrypted with
	Unprotect-ConfigFile, and written to a temporary .txt file that is opened in the
	default .txt editor (or the editor given by -Editor).

	The function waits until the temp file is saved. If the saved content differs
	from the original, it is re-encrypted with Protect-ConfigFile and the result is
	verified by decrypting it again:
	  * Local file source: the original .enc file is overwritten in place.
	  * URL source: the encrypted string is written to the pipeline and can be
	    copied to the clipboard. For raw.githubusercontent.com URLs, the GitHub
	    edit page is shown so the new content can be pasted in.

	Whatever happens (success, no changes, wrong password, timeout or Ctrl+C), any
	editor window showing the temp file is closed (forcefully if it does not close
	on its own) and the temp file is overwritten and deleted.

	Note: tabbed editors (Windows 11 Notepad, Notepad++, VS Code) close the whole
	window, not just the tab. Save any other work open in that editor first.
	.PARAMETER Source
	Path to a local encrypted file, or an http(s) URL of an encrypted file.
	.PARAMETER Password
	Password used to encrypt the file. If omitted, you are prompted for it securely.
	The same password is used to re-encrypt.
	.PARAMETER CopyToClipboard
	URL source only. Copies the new encrypted string to the clipboard without
	prompting. If omitted, you are asked whether to copy it.
	.PARAMETER Editor
	Optional path or name of the editor executable to use instead of the default
	.txt file association (e.g. notepad++.exe).
	.PARAMETER TimeoutMinutes
	How long to wait for the temp file to be saved before giving up and cleaning up.
	Defaults to 60. Use 0 to wait indefinitely.
	.EXAMPLE
	Update-ProtectedConfigFile -Source https://raw.githubusercontent.com/MauleTech/BinCache/refs/heads/main/Utilities/Sophos.enc
	Downloads Sophos.enc, prompts for the password, opens it for editing, and outputs the re-encrypted string.
	.EXAMPLE
	Update-ProtectedConfigFile -Source .\Sophos.enc -Password "MySecurePassword"
	Edits the local Sophos.enc and overwrites it with the re-encrypted content.
	.EXAMPLE
	Update-ProtectedConfigFile https://example.com/Action1.enc -CopyToClipboard -Editor notepad++.exe
	#>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory = $true, Position = 0)]
		[Alias('Path', 'Url', 'Uri')]
		[string]$Source,
		[string]$Password,
		[switch]$CopyToClipboard,
		[string]$Editor,
		[ValidateRange(0, 1440)]
		[int]$TimeoutMinutes = 60
	)

	$isUrl = $Source -match '^https?://'

	# Read the encrypted content
	if ($isUrl) {
		if ($Source -notmatch '^https://') {
			Write-Host "Warning: $Source is not HTTPS. The content is still integrity-checked by the password." -ForegroundColor Yellow
		}
		try {
			$encryptedContent = [string](Invoke-RestMethod -Uri $Source -UseBasicParsing -ErrorAction Stop)
		} catch {
			throw "Failed to download $Source : $($_.Exception.Message)"
		}
		$baseName = [System.IO.Path]::GetFileNameWithoutExtension(([System.Uri]$Source).AbsolutePath)
	} else {
		if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) {
			throw "File not found: $Source"
		}
		$sourceFullPath = (Resolve-Path -LiteralPath $Source).ProviderPath
		$encryptedContent = [System.IO.File]::ReadAllText($sourceFullPath)
		$baseName = [System.IO.Path]::GetFileNameWithoutExtension($sourceFullPath)
	}
	$encryptedContent = $encryptedContent.Trim()

	# Prompt for the password securely if not supplied
	if (-not $Password) {
		$securePassword = Read-Host -Prompt "Password for $baseName" -AsSecureString
		$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
		try {
			$Password = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
		} finally {
			[System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
		}
		if (-not $Password) { throw "A password is required." }
	}

	# Decrypt first so a wrong password fails before anything is written to disk
	$plainText = Unprotect-ConfigFile -EncryptedContent $encryptedContent -Password $Password

	# Temp file in the per-user temp folder with a unique, recognizable name
	$baseName = ($baseName -replace '[^A-Za-z0-9_.-]', '_')
	if (-not $baseName) { $baseName = 'ConfigFile' }
	$uniqueId = [System.IO.Path]::GetFileNameWithoutExtension([System.IO.Path]::GetRandomFileName())
	$tempName = "$baseName-$uniqueId"
	$tempTxt = Join-Path ([System.IO.Path]::GetTempPath()) "$tempName.txt"
	$tempEnc = Join-Path ([System.IO.Path]::GetTempPath()) "$tempName.enc"
	$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

	try {
		[System.IO.File]::WriteAllText($tempTxt, $plainText, $utf8NoBom)
		$originalWriteTime = (Get-Item -LiteralPath $tempTxt).LastWriteTimeUtc

		# Open in the requested editor, the default .txt editor, or Notepad as a fallback
		try {
			if ($Editor) {
				Start-Process -FilePath $Editor -ArgumentList "`"$tempTxt`"" -ErrorAction Stop
			} else {
				Start-Process -FilePath $tempTxt -ErrorAction Stop
			}
		} catch {
			Write-Host "Could not open the editor ($($_.Exception.Message)). Falling back to Notepad." -ForegroundColor Yellow
			Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$tempTxt`""
		}

		Write-Host "Opened decrypted content: $tempTxt" -ForegroundColor Cyan
		Write-Host "Edit and save the file to continue. Press Ctrl+C to cancel." -ForegroundColor Cyan

		# Wait for the file to be saved
		$deadline = if ($TimeoutMinutes -gt 0) { (Get-Date).AddMinutes($TimeoutMinutes) } else { [datetime]::MaxValue }
		$saved = $false
		while (-not $saved) {
			if ((Get-Date) -gt $deadline) {
				Write-Host "Timed out after $TimeoutMinutes minute(s) waiting for a save. No changes made." -ForegroundColor Yellow
				return
			}
			Start-Sleep -Milliseconds 500
			# Some editors save by delete-and-rename, so the file can briefly be missing
			$item = Get-Item -LiteralPath $tempTxt -ErrorAction SilentlyContinue
			if ($item -and $item.LastWriteTimeUtc -ne $originalWriteTime) { $saved = $true }
		}

		# Let the save settle: wait until the timestamp is stable and the file is readable
		$newText = $null
		for ($i = 0; $i -lt 20 -and $null -eq $newText; $i++) {
			$before = (Get-Item -LiteralPath $tempTxt -ErrorAction SilentlyContinue).LastWriteTimeUtc
			Start-Sleep -Milliseconds 750
			$after = (Get-Item -LiteralPath $tempTxt -ErrorAction SilentlyContinue).LastWriteTimeUtc
			if ($before -and $before -eq $after) {
				try {
					# ReadAllText honors any BOM the editor added and defaults to UTF-8
					$newText = [System.IO.File]::ReadAllText($tempTxt)
				} catch {
					Write-Verbose "Temp file not readable yet: $($_.Exception.Message)"
				}
			}
		}
		if ($null -eq $newText) {
			throw "Could not read the saved temp file. No changes made."
		}
		Write-Host "Save detected." -ForegroundColor Green

		if ($newText -ceq $plainText) {
			Write-Host "Content is unchanged. Nothing was re-encrypted." -ForegroundColor Yellow
			return
		}

		# Normalize to UTF-8 without BOM so a BOM is not baked into the decrypted output
		$newBytes = $utf8NoBom.GetBytes($newText)
		$fileBytes = [System.IO.File]::ReadAllBytes($tempTxt)
		if ([System.Convert]::ToBase64String($fileBytes) -ne [System.Convert]::ToBase64String($newBytes)) {
			Write-Verbose "Rewriting temp file as UTF-8 without BOM before encrypting"
			[System.IO.File]::WriteAllBytes($tempTxt, $newBytes)
		}

		# Encrypt to a temp .enc, then verify the round trip before replacing anything
		Protect-ConfigFile -Path $tempTxt -Password $Password -OutputPath $tempEnc 6>$null
		$newEncrypted = [System.IO.File]::ReadAllText($tempEnc)
		$verifyText = Unprotect-ConfigFile -EncryptedContent $newEncrypted -Password $Password
		if ($verifyText -cne $newText) {
			throw "Verification failed: the re-encrypted content does not decrypt to the edited text. No changes made."
		}
		$verifyText = $null

		if ($isUrl) {
			Write-Host "Re-encrypted content verified." -ForegroundColor Green
			if (-not $CopyToClipboard) {
				$answer = Read-Host -Prompt "Copy the encrypted string to the clipboard? (Y/N)"
				$CopyToClipboard = $answer -match '^\s*y'
			}
			if ($CopyToClipboard) {
				Set-Clipboard -Value $newEncrypted
				Write-Host "Encrypted string copied to the clipboard." -ForegroundColor Green
			}
			# Point at the GitHub web editor for raw.githubusercontent.com sources
			if ($Source -match '^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/(?:refs/heads/)?([^/]+)/(.+)$') {
				Write-Host "Paste it into: https://github.com/$($Matches[1])/$($Matches[2])/edit/$($Matches[3])/$($Matches[4])" -ForegroundColor Cyan
				Write-Host "raw.githubusercontent.com may serve the old content for a few minutes after the commit." -ForegroundColor Cyan
			}
			Write-Output $newEncrypted
		} else {
			# Write in place so the original file keeps its permissions
			[System.IO.File]::WriteAllText($sourceFullPath, $newEncrypted)
			Write-Host "Updated encrypted file: $sourceFullPath" -ForegroundColor Green
		}
	} finally {
		$plainText = $null
		$newText = $null
		$Password = $null

		# Close any editor window showing the temp file, forcefully if it does not close in time
		$editorProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -like "*$tempName*" })
		foreach ($proc in $editorProcs) {
			Write-Verbose "Closing $($proc.ProcessName) (PID $($proc.Id)): $($proc.MainWindowTitle)"
			try {
				[void]$proc.CloseMainWindow()
				if (-not $proc.WaitForExit(5000)) {
					Write-Host "Forcefully closing $($proc.ProcessName) (PID $($proc.Id))." -ForegroundColor Yellow
					Stop-Process -Id $proc.Id -Force -ErrorAction Stop
				}
			} catch {
				Write-Host "Could not close $($proc.ProcessName) (PID $($proc.Id)): $($_.Exception.Message)" -ForegroundColor Yellow
			}
		}

		# Overwrite then delete the plaintext temp file, retrying while an editor lets go of it
		$deleted = -not (Test-Path -LiteralPath $tempTxt)
		for ($i = 0; $i -lt 10 -and -not $deleted; $i++) {
			try {
				$length = (Get-Item -LiteralPath $tempTxt -ErrorAction Stop).Length
				[System.IO.File]::WriteAllBytes($tempTxt, (New-Object byte[] $length))
				Remove-Item -LiteralPath $tempTxt -Force -ErrorAction Stop
				$deleted = $true
			} catch {
				Write-Verbose "Temp file delete attempt $($i + 1) failed: $($_.Exception.Message)"
				Start-Sleep -Milliseconds 500
			}
		}
		if ($deleted) {
			Write-Verbose "Deleted temp file $tempTxt"
		} else {
			Write-Host "Could not delete the plaintext temp file. Delete it manually: $tempTxt" -ForegroundColor Red
		}
		Remove-Item -LiteralPath $tempEnc -Force -ErrorAction SilentlyContinue
	}
}

Function Update-PSWinGetPackages {
	If (Get-Command -Name "winget.exe" -ErrorAction SilentlyContinue) {
		& winget.exe update --all --silent --accept-package-agreements --accept-source-agreements --source winget --include-unknown --force --disable-interactivity
	} Else {
		Start-PSWinGet -Command 'Get-WinGetPackage | Where {$_.IsUpdateAvailable -eq $True} | Update-WinGetPackage -Mode Silent -Verbose'
	}
}

Function Update-PWSH {
	Write-Host "Updating PWSH"
	If (Get-Command winget -ErrorAction SilentlyContinue) {
		winget source update
		Invoke-WinGetInstall -Id Microsoft.PowerShell
	} Else {
		If (!(Get-Command choco -ErrorAction SilentlyContinue)) {Install-Choco}

		# Chocolatey v2.x refuses to install or upgrade ANY package while the lib folder
		# has unresolved dependency constraints (for example dotnet-8.0-desktopruntime or
		# dellcommandupdate declaring chocolatey-core.extension / vcredist140 without those
		# dependencies being present). Capture the upgrade output so we can detect that
		# state, heal it with Repair-ChocoDependency, and retry.
		$MaxAttempts = 3
		For ($Attempt = 1; $Attempt -le $MaxAttempts; $Attempt++) {
			$ChocoOutput = choco upgrade pwsh -y --force 2>&1
			$ChocoText = $ChocoOutput | Out-String
			Write-Host $ChocoText

			$DependencyBlocked = ($ChocoText -match 'packages failed') -and `
				($ChocoText -match 'Unable to (resolve|find a version)')
			If (-not $DependencyBlocked) { Break }

			If ($Attempt -lt $MaxAttempts) {
				Write-Host "PWSH upgrade blocked by unresolved Chocolatey dependencies. Repairing and retrying..." -ForegroundColor Yellow
				Repair-ChocoDependency -ChocoOutput $ChocoOutput | Out-Null
			} Else {
				Write-Host "PWSH upgrade still failing after dependency repair. See C:\ProgramData\chocolatey\logs\chocolatey.log." -ForegroundColor Red
			}
		}
	}
	# Update the system PATH env to correct previous install logic.
	$folderToSearch = "C:\Program Files\PowerShell\"

	# Find the folder containing pwsh.exe
	$pwshFolder = If (Test-Path $folderToSearch -ErrorAction SilentlyContinue) {Get-ChildItem -Path $folderToSearch -Recurse -Filter "pwsh.exe" | Select-Object -ExpandProperty Directory -First 1}

	# If the folder was found
	if ($pwshFolder) {
		# Get the current PATH
		$path = [Environment]::GetEnvironmentVariable("Path", "Machine")

		# Split the PATH into an array of folders
		$pathFolders = $path -split ";"

		# Find the index of the folder in the PATH that contains the string "C:\Program Files\Powershell\"
		$indexToUpdate = $pathFolders.IndexOf(($pathFolders | Where-Object { $_ -like "$folderToSearch*" }))

		# If the folder was found in the PATH
		if ($indexToUpdate -ge 0) {
			# Update the folder path in the PATH
			$pathFolders[$indexToUpdate] = $pwshFolder.FullName
		} else {
			# If the folder was not found in the PATH, add it
			$pathFolders += $pwshFolder.FullName
		}

		# Join the folders back into a string and update the PATH
		[Environment]::SetEnvironmentVariable("Path", ($pathFolders -join ";"), "Machine")
	} else {
		Write-Host "pwsh.exe not found in $folderToSearch"
	}
	$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")

}

Function Update-ScreenConnect {
	<#
	.SYNOPSIS
		Upgrades the MauleTech ScreenConnect client. Safe to push from the ScreenConnect server.
	.DESCRIPTION
		Downloads the MauleTech ScreenConnect client MSI from BinCache, verifies its SHA256 hash,
		compares its version with the installed client and upgrades only when the installed client
		is older (or repairs it with -Force). Machines that are already current are left alone.

		Why this exists: a command pushed from the ScreenConnect server runs as a child of the
		ScreenConnect client service, and the service will not stop while that command is running.
		An upgrade has to stop the service, so running msiexec inline from a pushed command deadlocks
		(MSI waits for the service, the service waits for the command, the command waits for msiexec).
		After about 4 minutes the MSI fails with error 1921 / exit 1603, rolls back, and the service is
		left stopped, so the machine drops offline.

		When this function detects that it is running inside the MauleTech ScreenConnect client's
		process tree, it hands the install to a one-time SYSTEM scheduled task and returns at once so
		the pushed command can exit. The worker then:
		  - waits for the pushed command process to exit
		  - waits for any other Windows Installer transaction to finish
		  - runs the MSI with a verbose log, retrying on 1618 and on error 1921
		  - always makes sure the ScreenConnect service is running when it is done
		  - removes its scheduled task

		The machine's custom properties (Company, Site, and so on) are kept. Without this, the client
		MSI replaces them with the placeholder values baked into the BinCache MSI ("SORT ME").

		If the new client service is blocked from starting (MSI error 1920, for example Sophos flagging
		the new ScreenConnect.ClientService.exe as a PUA), the MSI rolls back to the old client and the
		status line says BLOCKED with the reason. Allow the new client in the security product and rerun.

		Results are written to:
		  $ITFolder\Logs\ScreenConnect-Install.status  (one line: time, result, exit code, service, version)
		    Results: SUCCESS, CURRENT, PENDING, BLOCKED, SKIPPED, FAILED
		  $ITFolder\Logs\ScreenConnect-Install.log     (worker log, appended)
		  $ITFolder\Logs\ScreenConnect-MSI-*.log       (verbose MSI log for each attempt)
		The MSI and the worker script are kept in $env:ProgramFiles\MauleTech\ScreenConnect, which is
		locked to Administrators and SYSTEM because the scheduled task runs them as SYSTEM. The worker
		checks the MSI hash again before each attempt.
		Other ScreenConnect instances on the machine are ignored.
	.PARAMETER Force
		Repair the client even when the installed version matches the MSI (REINSTALL=ALL).
		Downgrades are always refused.
	.PARAMETER Detach
		Always hand the install to the scheduled task worker, even when not running under ScreenConnect.
	.PARAMETER NoDetach
		Never use the scheduled task worker; run the install in this process. Do not use this from a
		pushed ScreenConnect command, or it will deadlock as described above.
	.EXAMPLE
		Update-ScreenConnect
		Upgrades the client if it is older than the BinCache MSI. From a pushed ScreenConnect command
		this returns in a few seconds and the session disconnects briefly while the client is replaced.
	.EXAMPLE
		Update-ScreenConnect -Force
		Repairs the client even if it is already on the current version.
	.EXAMPLE
		Get-Content C:\IT\Logs\ScreenConnect-Install.status
		Push this a few minutes later to see the result on each machine.
	.NOTES
		MSI source:
		https://github.com/MauleTech/BinCache/raw/refs/heads/main/ScreenConnect.ClientSetup%20(MauleTech).msi
		When the BinCache MSI is updated after a server upgrade, update $InstallHash here and in
		Install-ScreenConnect (PS-Install.psm1), or fresh installs fail with a checksum mismatch.
	#>
	[CmdletBinding(DefaultParameterSetName = 'Auto')]
	param(
		[switch]$Force,
		[Parameter(ParameterSetName = 'Detach')]
		[switch]$Detach,
		[Parameter(ParameterSetName = 'NoDetach')]
		[switch]$NoDetach
	)

	if (-not $Global:ITFolder) { $Global:ITFolder = "$env:SystemDrive\IT" }

	# Only the MauleTech instance counts; other ScreenConnect instances may be installed on the machine
	$InstanceId  = 'f07df9e5f6734da4'
	$ServiceName = "ScreenConnect Client ($InstanceId)"
	$InstallURL  = 'https://github.com/MauleTech/BinCache/raw/refs/heads/main/ScreenConnect.ClientSetup%20(MauleTech).msi'
	$InstallHash = 'E4B9B332772BE2799EF131A655F7BED59E8C708D3895D096CEF06548529E882D'
	# The worker script and MSI run as SYSTEM, so they live in an admin-only folder. C:\IT is
	# writable by Authenticated Users, which would let any user swap the MSI or script first.
	$WorkFolder  = Join-Path $env:ProgramFiles 'MauleTech\ScreenConnect'
	$LogFolder   = Join-Path $Global:ITFolder 'Logs'
	$StatusFile  = Join-Path $LogFolder 'ScreenConnect-Install.status'
	$TaskName    = 'MauleTech-ScreenConnectUpdate'
	$null = New-Item -ItemType Directory -Path $LogFolder -Force

	# Administrators and SYSTEM only, nothing inherited, owned by Administrators
	Try {
		if (-not (Test-Path -LiteralPath $WorkFolder)) {
			$null = New-Item -ItemType Directory -Path $WorkFolder -Force -ErrorAction Stop
		}
		if ((Get-Item -LiteralPath $WorkFolder -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
			throw "$WorkFolder is a junction or symbolic link."
		}
		$Acl = New-Object System.Security.AccessControl.DirectorySecurity
		$Acl.SetAccessRuleProtection($true, $false)
		$Inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
		$Prop    = [System.Security.AccessControl.PropagationFlags]::None
		foreach ($Sid in 'S-1-5-18', 'S-1-5-32-544') {
			$Id = New-Object System.Security.Principal.SecurityIdentifier($Sid)
			$Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($Id, 'FullControl', $Inherit, $Prop, 'Allow')))
		}
		$Acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
		Set-Acl -LiteralPath $WorkFolder -AclObject $Acl -ErrorAction Stop
	} Catch {
		Write-Host "Could not secure the work folder ${WorkFolder}: $_" -ForegroundColor Red
		Set-Content -LiteralPath $StatusFile -Value ('{0} FAILED could not secure work folder: {1}' -f (Get-Date -Format 's'), $_)
		return
	}

	# Installed version of the MauleTech instance, from the service executable. The service and its
	# command line are read without WMI, so a broken WMI repository cannot hide an installed client.
	$ExistingService  = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
	$ServicePath      = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
	$InstalledVersion = $null
	if ($ExistingService -and $ServicePath -match '^"([^"]+)"') {
		$ServiceExe = $Matches[1]
		if (Test-Path -LiteralPath $ServiceExe) {
			$InstalledVersion = [version](Get-Item -LiteralPath $ServiceExe).VersionInfo.FileVersion
		}
	}
	Write-Verbose "Service '$ServiceName' found: $([bool]$ExistingService). Installed version: $InstalledVersion"

	# If an earlier run's worker is still running, it would absorb this request with its own
	# arguments, so stop here. Task Scheduler COM API: no WMI needed, state 4 = running.
	$Scheduler = $null
	Try {
		$Scheduler = New-Object -ComObject Schedule.Service
		$Scheduler.Connect()
		$RunningTask = $null
		Try { $RunningTask = $Scheduler.GetFolder('\').GetTask($TaskName) } Catch { $RunningTask = $null }
		if ($RunningTask -and $RunningTask.State -eq 4) {
			Write-Host "A ScreenConnect update is already running (scheduled task '$TaskName'). Check $StatusFile when it finishes." -ForegroundColor Yellow
			Set-Content -LiteralPath $StatusFile -Value ('{0} PENDING already running in scheduled task {1}' -f (Get-Date -Format 's'), $TaskName)
			return
		}
	} Catch {
		Write-Verbose "Could not query the Task Scheduler: $_"
	} Finally {
		if ($Scheduler) { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($Scheduler) }
	}

	# Download and verify the MSI
	Try {
		Write-Host 'Downloading the ScreenConnect client installer.' -ForegroundColor Cyan
		$Download = Get-FileDownload -URL $InstallURL -SaveToFolder $WorkFolder -Checksum $InstallHash
		$MsiPath  = $Download[-1]
		if (-not $MsiPath -or -not (Test-Path -LiteralPath $MsiPath)) { throw 'Download did not produce a file.' }
	} Catch {
		Write-Host "Error downloading the ScreenConnect installer: $_" -ForegroundColor Red
		Set-Content -LiteralPath $StatusFile -Value ('{0} FAILED download error: {1}' -f (Get-Date -Format 's'), $_)
		return
	}

	# Read MSI Property table values (ProductVersion, default service launch parameters)
	function Get-MsiPropertyValue([string]$Path, [string]$Name) {
		$Installer = $null; $Database = $null; $View = $null; $Record = $null
		Try {
			$Installer = New-Object -ComObject WindowsInstaller.Installer
			$Database  = $Installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $Installer, @($Path, 0))
			$View      = $Database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $Database, @("SELECT Value FROM Property WHERE Property='$Name'"))
			$null      = $View.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $View, $null)
			$Record    = $View.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $View, $null)
			$Value     = if ($Record) { $Record.GetType().InvokeMember('StringData', 'GetProperty', $null, $Record, 1) } else { $null }
			$null      = $View.GetType().InvokeMember('Close', 'InvokeMethod', $null, $View, $null)
			return $Value
		} Finally {
			foreach ($ComObject in @($Record, $View, $Database, $Installer)) {
				if ($ComObject) { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($ComObject) }
			}
		}
	}

	# Read the MSI ProductVersion so upgrade, repair and downgrade can be told apart
	$MsiVersion = $null
	Try {
		$MsiVersion = [version](Get-MsiPropertyValue -Path $MsiPath -Name 'ProductVersion')
	} Catch {
		Write-Warning "Could not read the MSI version: $_"
	}
	Write-Host "Installed version: $(if ($InstalledVersion) { $InstalledVersion } else { 'none' })  MSI version: $MsiVersion" -ForegroundColor Cyan

	$ExtraMsiArgs = ''

	# Keep this machine's custom properties (Company, Site, ...). The client MSI's
	# FixupServiceArguments action keeps the old session ID but lets every value present in the
	# MSI override the old one, and the BinCache MSI carries placeholder c= values ("SORT ME").
	# Passing the MSI's own launch parameters with this machine's c= values preserves them.
	if ($ExistingService -and $ServicePath -match '"\?([^"]*)"') {
		$OldParts = $Matches[1] -split '&'
		$OldCustom = @($OldParts | Where-Object { $_ -like 'c=*' })
		Try {
			$MsiParams = Get-MsiPropertyValue -Path $MsiPath -Name 'SERVICE_CLIENT_LAUNCH_PARAMETERS'
		} Catch {
			$MsiParams = $null
			Write-Warning "Could not read the MSI launch parameters: $_"
		}
		if ($OldCustom.Count -gt 0 -and $MsiParams -and $MsiParams -notmatch '"') {
			$NewParts  = @($MsiParams -split '&' | Where-Object { $_ -notlike 'c=*' }) + $OldCustom
			$NewParams = $NewParts -join '&'
			$ExtraMsiArgs = "SERVICE_CLIENT_LAUNCH_PARAMETERS=`"$NewParams`""
			Write-Host "Keeping custom properties: $(($OldCustom | ForEach-Object { [uri]::UnescapeDataString($_.Substring(2)) } | Where-Object { $_ }) -join ', ')" -ForegroundColor Cyan
		} elseif ($OldCustom.Count -gt 0) {
			Write-Warning 'Could not build launch parameters; custom properties may be reset to the MSI defaults.'
		}
	}
	if ($InstalledVersion -and $MsiVersion) {
		if ($InstalledVersion -gt $MsiVersion) {
			Write-Host "The installed client ($InstalledVersion) is newer than the BinCache MSI ($MsiVersion). Not downgrading; update BinCache and `$InstallHash." -ForegroundColor Yellow
			Set-Content -LiteralPath $StatusFile -Value ('{0} SKIPPED newer-than-msi version={1} msi={2}' -f (Get-Date -Format 's'), $InstalledVersion, $MsiVersion)
			return
		}
		if ($InstalledVersion -eq $MsiVersion) {
			if (-not $Force) {
				Write-Host "ScreenConnect is already up to date ($InstalledVersion). Use -Force to repair." -ForegroundColor Green
				Set-Content -LiteralPath $StatusFile -Value ('{0} CURRENT version={1}' -f (Get-Date -Format 's'), $InstalledVersion)
				return
			}
			# Same ProductCode: a plain /i is a no-op maintenance run, so request a full repair
			Write-Host 'Same version already installed. Repairing because -Force was given.' -ForegroundColor Yellow
			$ExtraMsiArgs = ("$ExtraMsiArgs REINSTALL=ALL REINSTALLMODE=vamus").Trim()
		} else {
			Write-Host "Upgrading ScreenConnect from $InstalledVersion to $MsiVersion." -ForegroundColor Yellow
		}
	} elseif (-not $ExistingService) {
		Write-Host 'ScreenConnect is not installed. Installing.' -ForegroundColor Yellow
	}

	# Are we running inside the MauleTech ScreenConnect client's process tree?
	# CommandRootPid is the process the service started for this command; the service will not
	# stop until it exits, so the worker waits for it. Backstage shells are not waited for: the
	# service ends them itself when it stops.
	$UnderScreenConnect = $false
	$TreeUnknown        = $false
	$CommandRootPid     = 0
	$CurrentPid         = $PID
	$Visited            = @{}
	for ($Depth = 0; $Depth -lt 32 -and $CurrentPid -and -not $Visited.ContainsKey($CurrentPid); $Depth++) {
		$Visited[$CurrentPid] = $true
		$Proc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$CurrentPid" -ErrorAction SilentlyContinue
		if (-not $Proc) {
			# This process must exist, so WMI is not answering and the process tree is unknown
			if ($Depth -eq 0) { $TreeUnknown = $true }
			break
		}
		$Parent = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($Proc.ParentProcessId)" -ErrorAction SilentlyContinue
		if ($Parent -and $Parent.Name -eq 'ScreenConnect.ClientService.exe' -and $Parent.ExecutablePath -like "*($InstanceId)*") {
			$UnderScreenConnect = $true
			if ($Proc.Name -notlike 'ScreenConnect.*') { $CommandRootPid = [int]$Proc.ProcessId }
			break
		}
		$CurrentPid = [int]$Proc.ParentProcessId
	}
	Write-Verbose "Under ScreenConnect: $UnderScreenConnect. Process tree unknown: $TreeUnknown. Command root PID: $CommandRootPid"
	if ($TreeUnknown -and $ExistingService -and -not $NoDetach) {
		Write-Host 'Could not read the process tree (WMI is not answering). Using the scheduled task to be safe.' -ForegroundColor Yellow
	}

	# The worker does the actual install. It runs inline or from a scheduled task, so it must be
	# self-contained: no functions from this module are available to it.
	$Worker = {
		param(
			[string]$MsiPath,
			[string]$ServiceName,
			[string]$ExpectedVersion,
			[string]$ExpectedHash,
			[string]$LogFolder,
			[string]$ExtraMsiArgs,
			[int]$WaitForPid,
			[string]$TaskName
		)
		$null = New-Item -ItemType Directory -Path $LogFolder -Force
		$LogFile    = Join-Path $LogFolder 'ScreenConnect-Install.log'
		$StatusFile = Join-Path $LogFolder 'ScreenConnect-Install.status'
		function Write-ScLog([string]$Message, [string]$Color = 'Gray') {
			$Line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
			Add-Content -LiteralPath $LogFile -Value $Line
			Write-Host $Message -ForegroundColor $Color
		}
		function Get-ScVersion {
			$SvcPath = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
			if ($SvcPath -match '^"([^"]+)"' -and (Test-Path -LiteralPath $Matches[1])) {
				return [version](Get-Item -LiteralPath $Matches[1]).VersionInfo.FileVersion
			}
			return $null
		}

		$ExitCode    = $null
		$Result      = 'FAILED'
		$BlockReason = $null
		$FailReason  = $null
		$StartTime   = Get-Date
		Try {
			Write-ScLog "=== ScreenConnect update started (worker PID $PID, expected version $ExpectedVersion) ===" 'Cyan'

			# Let the pushed ScreenConnect command exit first, or the service cannot stop
			if ($WaitForPid -gt 0) {
				$Waited = 0
				while ((Get-Process -Id $WaitForPid -ErrorAction SilentlyContinue) -and $Waited -lt 300) {
					if ($Waited -eq 0) { Write-ScLog "Waiting for the ScreenConnect command process (PID $WaitForPid) to exit." }
					Start-Sleep -Seconds 2
					$Waited += 2
				}
				if (Get-Process -Id $WaitForPid -ErrorAction SilentlyContinue) {
					Write-ScLog "Command process $WaitForPid still running after 300 seconds; continuing anyway." 'Yellow'
				} else {
					Write-ScLog 'Command process has exited.'
				}
			}

			for ($Attempt = 1; $Attempt -le 3; $Attempt++) {
				# Wait while another Windows Installer transaction is in progress
				$Waited = 0
				while ($Waited -lt 600) {
					$Busy = $false
					Try {
						$Mutex = $null
						if ([System.Threading.Mutex]::TryOpenExisting('Global\_MSIExecute', [ref]$Mutex)) { $Busy = $true; $Mutex.Dispose() }
					} Catch {
						$Busy = $true
					}
					if (-not $Busy) { break }
					if ($Waited -eq 0) { Write-ScLog 'Another Windows Installer transaction is running; waiting.' 'Yellow' }
					Start-Sleep -Seconds 10
					$Waited += 10
				}

				# Check the MSI again right before running it as SYSTEM
				$NowHash = if (Test-Path -LiteralPath $MsiPath) { (Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash } else { 'missing' }
				if ($ExpectedHash -and $NowHash -ne $ExpectedHash) {
					$FailReason = "MSI hash mismatch ($NowHash); not installing"
					Write-ScLog $FailReason 'Red'
					break
				}

				$MsiLog  = Join-Path $LogFolder ('ScreenConnect-MSI-{0}-{1}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $Attempt)
				$MsiArgs = ("/i `"$MsiPath`" /qn /norestart /l*v `"$MsiLog`" $ExtraMsiArgs").Trim()
				Write-ScLog "Attempt ${Attempt}: msiexec $MsiArgs"
				$Process  = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $MsiArgs -Wait -PassThru
				$ExitCode = $Process.ExitCode
				Write-ScLog "msiexec exit code: $ExitCode"

				if ($ExitCode -in @(0, 3010, 1641)) { break }
				$Service1921 = (Test-Path -LiteralPath $MsiLog) -and (Select-String -LiteralPath $MsiLog -Pattern 'Error 1921' -SimpleMatch -Quiet)
				if ($ExitCode -eq 1618) {
					Write-ScLog 'Exit 1618: another installation is in progress. Retrying in 60 seconds.' 'Yellow'
					Start-Sleep -Seconds 60
				} elseif ($Service1921) {
					Write-ScLog 'Error 1921: the ScreenConnect service could not be stopped. Retrying in 30 seconds.' 'Yellow'
					Start-Sleep -Seconds 30
				} else {
					Write-ScLog "msiexec failed with $ExitCode. See $MsiLog" 'Red'
					# Error 1920: the new service would not start. Usually security software
					# blocking the new client executable; Sophos logs it as a PUA detection.
					if ((Test-Path -LiteralPath $MsiLog) -and (Select-String -LiteralPath $MsiLog -Pattern 'Error 1920' -SimpleMatch -Quiet)) {
						$BlockReason = 'new service failed to start (Error 1920)'
						$AvEvent = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $StartTime } -ErrorAction SilentlyContinue |
							Where-Object { $_.ProviderName -match 'Sophos' -and $_.Message -match 'ScreenConnect' } | Select-Object -First 1
						if ($AvEvent) {
							$BlockReason = 'blocked by ' + $AvEvent.ProviderName + ': ' + (($AvEvent.Message -replace '\s+', ' ').Trim())
						}
						Write-ScLog "Cause: $BlockReason" 'Red'
					}
					break
				}
			}
		} Catch {
			Write-ScLog "Worker error: $_" 'Red'
		} Finally {
			# Safety net: never leave the client stopped, whatever happened above
			Try {
				for ($Try = 1; $Try -le 6; $Try++) {
					$Svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
					if (-not $Svc) { Write-ScLog "Service '$ServiceName' is not installed." 'Red'; break }
					if ($Svc.Status -eq 'Running') { break }
					if ($Svc.Status -in @('StopPending', 'StartPending')) {
						Write-ScLog "Service is $($Svc.Status); waiting."
						Start-Sleep -Seconds 10
						continue
					}
					Write-ScLog "Service is $($Svc.Status); starting it (try $Try)." 'Yellow'
					Try { Start-Service -Name $ServiceName -ErrorAction Stop } Catch { Write-ScLog "Start-Service failed: $_" 'Red'; Start-Sleep -Seconds 10 }
				}
			} Catch {
				Write-ScLog "Service check error: $_" 'Red'
			}

			$Svc        = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
			$State      = if ($Svc) { [string]$Svc.Status } else { 'Missing' }
			$NowVersion = Get-ScVersion
			$ExitOk     = $ExitCode -in @(0, 3010, 1641)
			$VersionOk  = (-not $ExpectedVersion) -or ("$NowVersion" -eq $ExpectedVersion)
			if ($ExitOk -and ($State -eq 'Running') -and $VersionOk) { $Result = 'SUCCESS' }
			elseif ($BlockReason) { $Result = 'BLOCKED' }
			$Color  = if ($Result -eq 'SUCCESS') { 'Green' } else { 'Red' }
			$Status = '{0} {1} exit={2} service={3} version={4}' -f (Get-Date -Format 's'), $Result, $ExitCode, $State, $NowVersion
			if ($BlockReason) { $Status += " reason=$BlockReason" }
			elseif ($FailReason) { $Status += " reason=$FailReason" }
			Write-ScLog "RESULT: $($Status.Substring(20))" $Color
			Set-Content -LiteralPath $StatusFile -Value $Status

			if ($TaskName) {
				Try {
					Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
				} Catch {
					$null = & "$env:SystemRoot\System32\schtasks.exe" /Delete /TN $TaskName /F 2>&1
				}
			}
		}
	}

	$WorkerArgs = @{
		MsiPath         = $MsiPath
		ServiceName     = $ServiceName
		ExpectedVersion = "$MsiVersion"
		ExpectedHash    = $InstallHash
		LogFolder       = $LogFolder
		ExtraMsiArgs    = $ExtraMsiArgs
		WaitForPid      = 0
		TaskName        = ''
	}

	$UseTask = $false
	if ($Detach) {
		$UseTask = $true
	} elseif (-not $NoDetach -and $ExistingService -and ($UnderScreenConnect -or $TreeUnknown)) {
		$UseTask = $true
	}

	if (-not $UseTask) {
		if ($NoDetach -and $ExistingService -and $UnderScreenConnect) {
			Write-Warning 'Running inline under the ScreenConnect client that is being replaced. This is likely to fail with error 1921.'
		}
		& $Worker @WorkerArgs
		return
	}

	# Delete the update task through the Task Scheduler COM API (no WMI, no native stderr to trip
	# a caller's ErrorActionPreference). A task that does not exist is not an error here.
	function Remove-ScUpdateTask {
		$Scheduler = $null
		Try {
			$Scheduler = New-Object -ComObject Schedule.Service
			$Scheduler.Connect()
			$Scheduler.GetFolder('\').DeleteTask($TaskName, 0)
		} Catch {
			Write-Verbose "Could not delete task '$TaskName' (it may not exist): $_"
		} Finally {
			if ($Scheduler) { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($Scheduler) }
		}
	}

	# Hand off to a one-time SYSTEM scheduled task so this ScreenConnect command can exit
	Try {
		$WorkerArgs.WaitForPid = $CommandRootPid
		$WorkerArgs.TaskName   = $TaskName
		$ConfigPath = Join-Path $WorkFolder 'Update-ScreenConnect.json'
		$ScriptPath = Join-Path $WorkFolder 'Update-ScreenConnect-Worker.ps1'
		$WorkerArgs | ConvertTo-Json | Set-Content -LiteralPath $ConfigPath -Encoding ASCII
		$Launcher = @(
			"`$Config = Get-Content -LiteralPath '$($ConfigPath -replace "'", "''")' -Raw | ConvertFrom-Json"
			'$WorkerArgs = @{}'
			'$Config.PSObject.Properties | ForEach-Object { $WorkerArgs[$_.Name] = $_.Value }'
			"& {$($Worker.ToString())} @WorkerArgs"
		) -join "`r`n"
		Set-Content -LiteralPath $ScriptPath -Value $Launcher -Encoding ASCII

		Set-Content -LiteralPath $StatusFile -Value ('{0} PENDING handed off to scheduled task {1}' -f (Get-Date -Format 's'), $TaskName)
		$TaskCommand = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
		$TaskArgs    = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ScriptPath`""
		$Registered = $false
		if (Get-Command -Name Register-ScheduledTask -ErrorAction SilentlyContinue) {
			# The ScheduledTasks cmdlets go through WMI/CIM; if they fail, fall back to the COM API
			Try {
				$Action    = New-ScheduledTaskAction -Execute $TaskCommand -Argument $TaskArgs -ErrorAction Stop
				$Principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest -ErrorAction Stop
				$Settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ErrorAction Stop
				$null = Register-ScheduledTask -TaskName $TaskName -Action $Action -Principal $Principal -Settings $Settings -Force -ErrorAction Stop
				Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
				$Registered = $true
			} Catch {
				Write-Host "ScheduledTasks cmdlets failed ($_). Trying the Task Scheduler COM API." -ForegroundColor Yellow
				Remove-ScUpdateTask
			}
		}
		if (-not $Registered) {
			# Task Scheduler COM API: no WMI needed, available on every supported Windows version, and
			# sets the same battery and time-limit settings as the cmdlets. No trigger: run on demand.
			$Scheduler = $null
			Try {
				$Scheduler = New-Object -ComObject Schedule.Service
				$Scheduler.Connect()
				$Definition = $Scheduler.NewTask(0)
				$Definition.Settings.DisallowStartIfOnBatteries = $false
				$Definition.Settings.StopIfGoingOnBatteries     = $false
				$Definition.Settings.ExecutionTimeLimit         = 'PT1H'
				$Definition.Principal.RunLevel                  = 1   # TASK_RUNLEVEL_HIGHEST
				$ExecAction = $Definition.Actions.Create(0)           # TASK_ACTION_EXEC
				$ExecAction.Path      = $TaskCommand
				$ExecAction.Arguments = $TaskArgs
				# 6 = TASK_CREATE_OR_UPDATE, 5 = TASK_LOGON_SERVICE_ACCOUNT
				$ComTask = $Scheduler.GetFolder('\').RegisterTaskDefinition($TaskName, $Definition, 6, 'SYSTEM', $null, 5)
				$null = $ComTask.Run($null)
			} Finally {
				if ($Scheduler) { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($Scheduler) }
			}
		}
		Write-Host "ScreenConnect update handed off to scheduled task '$TaskName'." -ForegroundColor Green
		Write-Host 'This ScreenConnect session will disconnect briefly while the client is replaced.' -ForegroundColor Yellow
		Write-Host "Check the result in a few minutes with: Get-Content '$StatusFile'" -ForegroundColor Cyan
	} Catch {
		Write-Host "Could not create the update task: $_" -ForegroundColor Red
		Write-Host 'Not running the install inline: from a ScreenConnect command it would deadlock and leave the client stopped.' -ForegroundColor Red
		Set-Content -LiteralPath $StatusFile -Value ('{0} FAILED could not create scheduled task: {1}' -f (Get-Date -Format 's'), $_)
		# Do not leave a half-created task behind
		Remove-ScUpdateTask
	}
}

Function Update-Windows {
	<#
	.SYNOPSIS
	Installs Windows software and driver updates using PSWindowsUpdate.
	.DESCRIPTION
	Installs Microsoft Update software and driver updates via PSWindowsUpdate, installing or
	repairing the module first if needed. Updates listed in the $ExcludedKBs array near the top
	of this function are never installed. Edit that list to permanently add or remove exclusions.
	.PARAMETER NoSoftware
	Skip software updates.
	.PARAMETER NoDrivers
	Skip driver updates.
	.PARAMETER ExcludeKB
	Additional KB article IDs (for example "KB1234567") to skip for this run only. These are
	combined with the permanent $ExcludedKBs list.
	.EXAMPLE
	Update-Windows
	Installs all available updates except those in the permanent exclusion list.
	.EXAMPLE
	Update-Windows -ExcludeKB "KB1234567"
	Installs all available updates except the permanent exclusions and KB1234567.
	#>
	[CmdletBinding()]
	param
	(
		[Parameter(Mandatory=$False)]
		[switch]$NoSoftware,

		[Parameter(Mandatory=$False)]
		[switch]$NoDrivers,

		[Parameter(Mandatory=$False)]
		[ValidatePattern('^KB\d{6,8}$')]
		[string[]]$ExcludeKB
	)

	# Permanent exclusion list. Add or remove KB IDs here, one per line, in the form 'KB1234567'.
	$ExcludedKBs = @(
		'KB5002914'
	)
	$NotKB = @($ExcludedKBs + $ExcludeKB | Where-Object { $_ } | Select-Object -Unique)
	If ($NotKB.Count -gt 0) {
		Write-Host "Excluding updates: $($NotKB -join ', ')" -ForegroundColor Cyan
	}
	$WUExclude = @{}
	If ($NotKB.Count -gt 0) { $WUExclude['NotKBArticleID'] = $NotKB }

	Function RegMU {
		Write-Host "Checking Microsoft Update Service"
		If ((Get-WUServiceManager).Name -like "Microsoft Update") {
			Write-Host "Microsoft Update Service found, it's good to go."
		} else {
			Write-Host "Microsoft Update Service not found, registering it."
			Add-WUServiceManager -ServiceID 7971f918-a847-4430-9279-4a52d1efe18d -Confirm:$false
		}
	}
	Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.208 -Force -ErrorAction SilentlyContinue
	Install-PackageProvider -Name NuGet -MinimumVersion 3.0.0.1 -Force -ErrorAction SilentlyContinue

	
	If ($PSVersionTable.PSVersion.Major -lt "5") {
		Write-Host "Powershell needs an update, installing now"
		If (!(Test-Path "C:\ProgramData\chocolatey\bin\choco.exe" -ErrorAction SilentlyContinue) ){Install-Choco}
		& "C:\ProgramData\chocolatey\bin\choco.exe" install dotnet4.5.2 -y
		& "C:\ProgramData\chocolatey\bin\choco.exe" install powershell -y
		Write-Host "Reboot computer and run script again"
	} Else {
		If ((Get-Command Get-WUInstall -ErrorAction SilentlyContinue) -And ((Get-Command Get-WUInstall -ErrorAction SilentlyContinue).Version.Major -lt "2")) {
			$Module = Get-Module -Name PSWindowsUpdate
			Write-Host "Removing an out of date PSWindowsUpdate"
			Uninstall-Module $Module.Name
			Remove-Module $Module.Name
			Remove-Item $Module.ModuleBase -Recurse -Force
		}
	
		If (-Not (((Get-Command Get-WUInstall -ErrorAction SilentlyContinue).Version.Major -ge "2") -and ((Get-Command Get-WUInstall -ErrorAction SilentlyContinue).Version.Minor -ge "1"))) {
			Write-Host "Attempting automatic installation of PSWUI 2.2.1.5"
			Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.208 -Force -ErrorAction SilentlyContinue
			Install-PackageProvider -Name NuGet -MinimumVersion 3.0.0.1 -Force -ErrorAction SilentlyContinue
			Install-Module -Name PSWindowsUpdate -MinimumVersion 2.2.1.5 -Force -ErrorAction SilentlyContinue
			Import-Module PSWindowsUpdate
			RegMU
			If (-Not (((Get-Command Get-WUInstall -ErrorAction SilentlyContinue).Version.Major -ge "2") -and ((Get-Command Get-WUInstall -ErrorAction SilentlyContinue).Version.Minor -ge "1"))) {
				Write-Host "Attempting Manual installation of PSWUI 2.2.1.5"
				New-Item -ItemType Directory -Force -Path '$ITFolder' -ErrorAction Stop
				Invoke-ValidatedDownload -Uri 'https://cdn.powershellgallery.com/packages/pswindowsupdate.2.2.1.5.nupkg' -OutFile '$ITFolder\pswindowsupdate.2.2.1.5.zip'
				New-Item -ItemType Directory -Force -Path 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules\PSWindowsUpdate\2.2.1.5' -ErrorAction Stop
				Expand-Archive -LiteralPath '$ITFolder\pswindowsupdate.2.2.1.5.zip' -DestinationPath 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules\PSWindowsUpdate\2.2.1.5' -ErrorAction Stop
				Import-Module PSWindowsUpdate -ErrorAction Stop
				RegMU
			}
		}
	
		If (((Get-Command Get-WUInstall -ErrorAction SilentlyContinue).Version.Major -ge "2") -and ((Get-Command Get-WUInstall -ErrorAction SilentlyContinue).Version.Minor -ge "1")) {
			Write-Host "PSWindowsUpdate is installed! Attempting Updates"
			If ($NoDrivers -ne $True) {
				Write-Host "Checking for DRIVER Updates..."
				try {
					Get-WUInstall -MicrosoftUpdate -AcceptAll -Install -UpdateType Driver -IgnoreReboot @WUExclude -ErrorAction Stop -Verbose
				}
				catch {
					Write-Warning "Driver update check failed. Running Reset-WUComponents..."
					Reset-WUComponents
					Write-Host "Retrying DRIVER Updates..."
					Get-WUInstall -MicrosoftUpdate -AcceptAll -Install -UpdateType Driver -IgnoreReboot @WUExclude -ErrorAction Stop -Verbose
				}
			}

			If ($NoSoftware -ne $True) {
				Write-Host "Checking for SOFTWARE Updates..."
				try {
					Get-WUInstall -MicrosoftUpdate -AcceptAll -Install -UpdateType Software -IgnoreReboot @WUExclude -ErrorAction Stop -Verbose
				}
				catch {
					Write-Warning "Software update check failed. Running Reset-WUComponents..."
					Reset-WUComponents
					Write-Host "Retrying SOFTWARE Updates..."
					Get-WUInstall -MicrosoftUpdate -AcceptAll -Install -UpdateType Software -IgnoreReboot @WUExclude -ErrorAction Stop -Verbose
				}
			}
		} Else {
			Write-Host "PSWindowsUpdate is failing to install, please investigate"
		}
	}
	Write-Host "End of Install Windows Updates"
}

Function Update-WindowsApps {
	Write-Host "Updating Windows Apps"
		Start-Process ms-windows-store:
		Start-Sleep -Seconds 5
		(Get-WmiObject -Namespace "root\cimv2\mdm\dmmap" -Class "MDM_EnterpriseModernAppManagement_AppManagement01").UpdateScanMethod()
	Write-Host "Update Windows Apps initiated"
}

Function Update-WindowsTo11 {
	<#
	.SYNOPSIS
	Upgrade Windows 10 to Windows 11 via network share or ISO download.

	.DESCRIPTION
	Checks eligibility (TPM, Secure Boot, RAM, disk space), detects policy blockers,
	then attempts the upgrade from a network share first, falling back to ISO download.
	Bypasses hardware requirement checks via registry for unsupported machines.

	.PARAMETER LogPath
	Path for structured log file. Defaults to $ITFolder\Logs with timestamped filename.

	.PARAMETER Force
	Force the upgrade even if the system appears to already be running Windows 11 26H2+
	(build 26300 or later). Machines on 25H2 (build 26200) or earlier upgrade without it.

	.PARAMETER DownloadOnly
	Only download the Windows 11 ISO without installing. Saved to $ITFolder\Downloads.

	.PARAMETER ShowProgress
	Run setup.exe with visible progress UI instead of quiet mode (/quiet flag omitted).

	.PARAMETER NoDllSeeding
	Forcefully disable all DLL seeding. By default, when setup.exe fails with a DLL
	version-mismatch exit code (0x8007007F / 0xC06D007F) or an unknown exit code, the
	function seeds the Win11 wdscore.dll and wimgapi.dll from the install media into
	System32 (backing up the originals to .win10bak) and retries. With this switch
	set, that seeding step is skipped entirely: System32 is never modified and no
	services or processes are stopped to release locked DLLs.

	.PARAMETER DownloadUrl
	A manually-provided direct download URL for the Windows 11 ISO. When specified,
	the Fido URL-generation step is skipped entirely and this URL is used instead.
	Useful when auto-generation via Fido fails.

	.PARAMETER ScheduleAt
	Schedule the upgrade to run at a future date/time instead of immediately.
	Accepts any valid [datetime] value. Creates a one-time Windows Scheduled Task
	that runs as SYSTEM with highest privileges, surviving logoffs and reboots.
	All other parameters (Force, ShowProgress, etc.) are forwarded to the scheduled run.
	The task is registered with WakeToRun and the active power plan's AC "Allow
	wake timers" setting is enabled, so a sleeping or hibernating machine wakes
	to run it. It starts on AC power only, but is not stopped once it is running.

	Examples:
	  -ScheduleAt "11:00 PM"           # Tonight (or tomorrow if past 11pm)
	  -ScheduleAt "3/28/2026 8:00 PM"  # Specific date and time

	.PARAMETER ScheduledTaskName
	Name for the scheduled task. Defaults to "MauleTech-UpdateWindowsTo11".
	Use to customize the task name or avoid conflicts with existing tasks.

	.PARAMETER NetworkPaths
	Array of UNC paths to check in priority order. Entries ending in setup.exe are run
	directly from the share. Entries ending in .iso are tried only if no setup.exe entry
	succeeded: the ISO is copied to $ITFolder\Downloads and mounted locally, before any
	internet download is attempted.

	.EXAMPLE
	Update-WindowsTo11 -ScheduleAt "11:00 PM"
	Schedule the upgrade for tonight at 11 PM (or tomorrow if 11 PM has passed).

	.EXAMPLE
	Update-WindowsTo11 -ScheduleAt "3/28/2026 8:00 PM" -ShowProgress
	Schedule the upgrade for a specific date with visible progress UI.

	.EXAMPLE
	Update-WindowsTo11 -ScheduleAt "2:00 AM" -ScheduledTaskName "Win11-Upgrade-PC42"
	Schedule with a custom task name for easier identification.

	.NOTES
	Requires: PowerShell as Administrator, Internet access or WSUS/network share.
	Dependencies: MauleTech PWSH functions (loaded via irm ps.mauletech.com | iex).
	#>

	[CmdletBinding()]
	param(
		[string]$LogPath,
		[switch]$Force,
		[switch]$DownloadOnly,
		[switch]$ShowProgress,
		[switch]$NoDllSeeding,
		[string]$DownloadUrl,
		[datetime]$ScheduleAt,
		[string]$ScheduledTaskName = "MauleTech-UpdateWindowsTo11",
		[string[]]$NetworkPaths = @(
			"\\zeus\Win11Install$\Win11_26H2_English_x64.12.26\setup.exe",
			"\\dc0\Win11$\setup.exe",
			"\\fileserver\Images\Win11\setup.exe",
			"\\zeus\Win11Install$\Win11_26H2_English_x64.iso"
		)
	)

	#region Helpers
	# Known setup.exe exit codes and whether they are retryable
	$SetupExitCodes = @{
		[int]0x00000000 = @{ Message = "Success";                                                    Retryable = $false }
		[int]0xC1900210 = @{ Message = "No compatibility issues found";                              Retryable = $false }
		[int]0xC1900208 = @{ Message = "Compatibility issues found (actionable)";                    Retryable = $false }
		[int]0xC1900204 = @{ Message = "Migration choice not available";                             Retryable = $false }
		[int]0xC1900200 = @{ Message = "Machine does not meet minimum requirements";                 Retryable = $false }
		[int]0xC190020E = @{ Message = "Machine does not meet minimum requirements (disk space)";    Retryable = $false }
		[int]0x80070005 = @{ Message = "Access denied -- insufficient privileges";                   Retryable = $false }
		[int]0x80070070 = @{ Message = "Not enough disk space";                                      Retryable = $false }
		[int]0x80070002 = @{ Message = "File not found";                                             Retryable = $false }
		[int]0x8007007F = @{ Message = "ERROR_PROC_NOT_FOUND -- DLL version mismatch (wdscore.dll / wimgapi.dll)"; Retryable = $true  }
		[int]0xC06D007F = @{ Message = "Delay-load DLL failure (ERROR_PROC_NOT_FOUND) -- wimgapi.dll version mismatch"; Retryable = $true  }
		[int]0x80070490 = @{ Message = "Element not found";                                          Retryable = $false }
		[int]0x800704DD = @{ Message = "User cancelled the operation";                               Retryable = $false }
		[int]0xC1900101 = @{ Message = "SAFE_OS phase error -- driver or hardware issue";            Retryable = $false }
		[int]0xC1420127 = @{ Message = "Disk space error during installation";                       Retryable = $false }
	}

	function Write-Log {
		param(
			[Parameter(Mandatory)]
			[string]$Message,
			[ValidateSet("INFO", "WARNING", "ERROR", "SUCCESS")]
			[string]$Level = "INFO"
		)
		$LogEntry = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [$Level] $Message"
		Add-Content -Path $script:LogFile -Value $LogEntry -ErrorAction SilentlyContinue

		switch ($Level) {
			"ERROR"   { Write-Host "[ERROR]   $Message" -ForegroundColor Red }
			"WARNING" { Write-Host "[WARN]    $Message" -ForegroundColor Yellow }
			"SUCCESS" { Write-Host "[OK]      $Message" -ForegroundColor Green }
			default   { Write-Host "[INFO]    $Message" -ForegroundColor Cyan }
		}
	}

	function Get-SetupExitInfo {
		param([int]$ExitCode)
		# Hashtable keys were built with [int]0x... casts (same Int32 bit pattern), so look up
		# directly with the Int32 value. Converting through uint32 then back to [int] overflows
		# for codes > 0x7FFFFFFF (e.g. 0x8007007F -> uint32 2147942527 > Int32.MaxValue).
		$info = $SetupExitCodes[$ExitCode]
		if ($info) { return $info }
		# Unknown code -- assume not retryable
		$UnsignedCode = [uint32]("0x{0:X8}" -f $ExitCode)
		return @{ Message = "Unknown exit code: 0x$("{0:X8}" -f $UnsignedCode)"; Retryable = $false }
	}

	function Start-Win11Setup {
		<#
		.DESCRIPTION
		Runs setup.exe with registry bypasses and returns a result object
		with .Success (bool) and .BitLockerSuspended (bool).

		First attempt runs setup.exe untouched -- no DLL injection, no staging.
		If it fails with a DLL-related code (0x8007007F, 0xC06D007F) or an unknown
		exit code, wdscore.dll and wimgapi.dll are seeded from the install media
		sources into System32 and the upgrade is retried. If the seeded retry still
		fails, the original Win10 DLLs are restored from .win10bak backups.

		When -NoDllSeeding is set, the seeding step is skipped entirely and System32
		is never modified, even on DLL-related exit codes.
		#>
		param(
			[Parameter(Mandatory)]
			[string]$SetupPath,
			[switch]$ShowProgress,
			[switch]$NoDllSeeding
		)

		$Result = [PSCustomObject]@{
			Success            = $false
			BitLockerSuspended = $false
		}

		# Reset DLL seeding state for this invocation
		$script:WdscoreSeeded     = $false
		$script:WimgapiSeeded     = $false
		$script:WdscoreBackupPath = $null
		$script:WimgapiBackupPath = $null

		Write-Log "Attempting Windows 11 setup with path: $SetupPath"

		if (-not (Test-Path $SetupPath)) {
			Write-Log "setup.exe not found at $SetupPath" -Level "ERROR"
			return $Result
		}

		# Verify Authenticode signature before execution
		$sig = Get-AuthenticodeSignature -FilePath $SetupPath -ErrorAction SilentlyContinue
		if (-not $sig -or $sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
			Write-Log "setup.exe Authenticode signature validation failed (Status: $($sig.Status)). Aborting." -Level "ERROR"
			return $Result
		}
		Write-Log "Authenticode signature verified: $($sig.SignerCertificate.Subject)"

		# Helper: take ownership of a System32 file and copy with lock-handling.
		# Used both for seeding Win11 DLLs and for restoring Win10 backups on revert.
		function Copy-DllWithLockHandling {
			param(
				[Parameter(Mandatory)][string]$Source,
				[Parameter(Mandatory)][string]$Destination,
				[Parameter(Mandatory)][string]$DisplayName
			)

			& takeown /f $Destination 2>&1 | Out-Null
			& icacls $Destination /grant "administrators:F" 2>&1 | Out-Null

			try {
				Copy-Item $Source $Destination -Force -ErrorAction Stop
			} catch {
				Write-Log "Copy of $DisplayName failed (file likely locked): $($_.Exception.Message) -- attempting to release lock" -Level "WARNING"

				# Stop services holding the file before killing host processes -- avoids
				# tearing down unrelated services that share the same svchost instance.
				$DstNorm = [System.IO.Path]::GetFullPath($Destination)
				$lockers = Get-Process | Where-Object {
					try {
						$_.Modules -and ($_.Modules | Where-Object {
							[System.IO.Path]::GetFullPath($_.FileName) -eq $DstNorm
						})
					} catch { $false }
				}

				$stoppedServices = @()
				foreach ($proc in $lockers) {
					$svc = Get-CimInstance Win32_Service -Filter "ProcessId = $($proc.Id)" -ErrorAction SilentlyContinue |
						Where-Object { $_.State -eq 'Running' }
					if ($svc) {
						foreach ($s in $svc) {
							Write-Log "Stopping service '$($s.Name)' (PID $($proc.Id)) to release $DisplayName" -Level "WARNING"
							Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
							$stoppedServices += $s.Name
						}
					} else {
						Write-Log "Stopping process $($proc.Name) (PID $($proc.Id)) to release $DisplayName" -Level "WARNING"
						Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
					}
				}

				if (-not $lockers) {
					Write-Log "No process found with $DisplayName loaded as a module -- lock may be held by a file handle (AV, indexer, etc.)" -Level "WARNING"
				}

				Start-Sleep -Seconds 2
				Copy-Item $Source $Destination -Force -ErrorAction Stop

				foreach ($svcName in $stoppedServices) {
					Start-Service -Name $svcName -ErrorAction SilentlyContinue
				}
			}
		}

		# Helper: seed Win11 wdscore.dll and wimgapi.dll into System32 from the
		# install media sources directory. Sets $script:Wdscore/WimgapiSeeded and
		# backup paths on success. Only the existing System32 copy is replaced;
		# the prior version is preserved at .win10bak so it can be restored.
		function Invoke-DllSeed {
			$SourcesDir = Join-Path (Split-Path $SetupPath -Parent) "sources"

			# wdscore.dll: CAutomationManager init failure -> 0x8007007F if version differs
			$WdsSrc = Join-Path $SourcesDir "wdscore.dll"
			$WdsDst = "$env:SystemRoot\System32\wdscore.dll"
			if (Test-Path $WdsSrc) {
				$srcVer = (Get-Item $WdsSrc).VersionInfo.FileVersion
				$dstVer = (Get-Item $WdsDst -ErrorAction SilentlyContinue).VersionInfo.FileVersion
				Write-Log "wdscore.dll: sources=$srcVer, System32=$dstVer"

				if ($srcVer -ne $dstVer) {
					try {
						if (Test-Path $WdsDst) {
							$script:WdscoreBackupPath = "$env:SystemRoot\System32\wdscore.dll.win10bak"
							Copy-Item $WdsDst $script:WdscoreBackupPath -Force -ErrorAction SilentlyContinue
						}
						Copy-DllWithLockHandling -Source $WdsSrc -Destination $WdsDst -DisplayName "wdscore.dll"
						$script:WdscoreSeeded = $true
						Write-Log "Win11 wdscore.dll ($srcVer) seeded into System32" -Level "SUCCESS"
					} catch {
						Write-Log "Failed to seed wdscore.dll into System32: $($_.Exception.Message)." -Level "WARNING"
					}
				} else {
					Write-Log "wdscore.dll already matches sources version -- no seeding needed"
				}
			} else {
				Write-Log "wdscore.dll not found at $WdsSrc -- seeding skipped" -Level "WARNING"
			}

			# wimgapi.dll: SetupPlatform.dll delay-load failure -> 0xC06D007F if too old
			$WimSrc = Join-Path $SourcesDir "wimgapi.dll"
			$WimDst = "$env:SystemRoot\System32\wimgapi.dll"
			if (Test-Path $WimSrc) {
				$wimSrcVer = (Get-Item $WimSrc).VersionInfo.FileVersion
				$wimDstVer = (Get-Item $WimDst -ErrorAction SilentlyContinue).VersionInfo.FileVersion
				Write-Log "wimgapi.dll: sources=$wimSrcVer, System32=$wimDstVer"

				if ($wimSrcVer -ne $wimDstVer) {
					try {
						if (Test-Path $WimDst) {
							$script:WimgapiBackupPath = "$env:SystemRoot\System32\wimgapi.dll.win10bak"
							Copy-Item $WimDst $script:WimgapiBackupPath -Force -ErrorAction SilentlyContinue
						}
						Copy-DllWithLockHandling -Source $WimSrc -Destination $WimDst -DisplayName "wimgapi.dll"
						$script:WimgapiSeeded = $true
						Write-Log "Win11 wimgapi.dll ($wimSrcVer) seeded into System32" -Level "SUCCESS"
					} catch {
						Write-Log "Failed to seed wimgapi.dll into System32: $($_.Exception.Message)." -Level "WARNING"
					}
				} else {
					Write-Log "wimgapi.dll already matches sources version -- no seeding needed"
				}
			} else {
				Write-Log "wimgapi.dll not found at $WimSrc -- seeding skipped" -Level "WARNING"
			}
		}

		# Helper: restore Win10 DLLs from .win10bak backups when seeded retries fail.
		# Leaves the system in the same state as before Start-Win11Setup ran.
		function Restore-SeededDlls {
			if ($script:WdscoreSeeded -and $script:WdscoreBackupPath -and (Test-Path $script:WdscoreBackupPath)) {
				try {
					Copy-DllWithLockHandling -Source $script:WdscoreBackupPath -Destination "$env:SystemRoot\System32\wdscore.dll" -DisplayName "wdscore.dll (revert)"
					Remove-Item $script:WdscoreBackupPath -Force -ErrorAction SilentlyContinue
					$script:WdscoreSeeded = $false
					Write-Log "wdscore.dll reverted to original Win10 version" -Level "SUCCESS"
				} catch {
					Write-Log "Failed to revert wdscore.dll: $($_.Exception.Message). Backup remains at $($script:WdscoreBackupPath)" -Level "ERROR"
				}
			}

			if ($script:WimgapiSeeded -and $script:WimgapiBackupPath -and (Test-Path $script:WimgapiBackupPath)) {
				try {
					Copy-DllWithLockHandling -Source $script:WimgapiBackupPath -Destination "$env:SystemRoot\System32\wimgapi.dll" -DisplayName "wimgapi.dll (revert)"
					Remove-Item $script:WimgapiBackupPath -Force -ErrorAction SilentlyContinue
					$script:WimgapiSeeded = $false
					Write-Log "wimgapi.dll reverted to original Win10 version" -Level "SUCCESS"
				} catch {
					Write-Log "Failed to revert wimgapi.dll: $($_.Exception.Message). Backup remains at $($script:WimgapiBackupPath)" -Level "ERROR"
				}
			}
		}

		# Helper: clear C:\$WINDOWS.~BT so setup doesn't reuse stale DLLs from a
		# prior failed run. Called before the first attempt and again before any
		# retry that follows DLL seeding.
		function Clear-WindowsBT {
			$BtPath = 'C:\$WINDOWS.~BT'
			if (Test-Path -LiteralPath $BtPath) {
				Write-Log "Removing stale $BtPath to prevent DLL version conflicts..." -Level "WARNING"
				& takeown /f $BtPath /a /r /d y 2>&1 | Out-Null
				& icacls $BtPath /grant "administrators:F" /t /q 2>&1 | Out-Null
				& icacls $BtPath /grant "SYSTEM:F" /t /q 2>&1 | Out-Null
				Remove-Item -LiteralPath $BtPath -Recurse -Force -ErrorAction SilentlyContinue
				if (Test-Path -LiteralPath $BtPath) {
					Write-Log "$BtPath could not be fully removed (locked files may remain). Setup may reuse stale DLLs." -Level "WARNING"
				} else {
					Write-Log "Stale upgrade cache cleared" -Level "SUCCESS"
				}
			}
		}

		try {
			Clear-WindowsBT

			# Suspend BitLocker if active
			Write-Log "Checking BitLocker status..."
			$BitLockerVolume = Get-BitLockerVolume -MountPoint "C:" -ErrorAction SilentlyContinue
			if ($BitLockerVolume -and $BitLockerVolume.ProtectionStatus -eq 'On') {
				Write-Log "BitLocker active -- suspending for 5 reboots..." -Level "WARNING"
				try {
					Suspend-BitLocker -MountPoint "C:" -RebootCount 5 -ErrorAction Stop | Out-Null
					$Result.BitLockerSuspended = $true
					Write-Log "BitLocker suspended successfully" -Level "SUCCESS"
				} catch {
					Write-Log "Failed to suspend BitLocker: $($_.Exception.Message). Manual intervention may be needed." -Level "WARNING"
				}
			} else {
				Write-Log "BitLocker not active or not found"
			}

			# Set registry keys to bypass hardware requirement checks
			$AppCompatBase = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags"
			Remove-Item -Path "$AppCompatBase\CompatMarkers" -Recurse -Force -ErrorAction SilentlyContinue
			Remove-Item -Path "$AppCompatBase\Shared" -Recurse -Force -ErrorAction SilentlyContinue
			Remove-Item -Path "$AppCompatBase\TargetVersionUpgradeExperienceIndicators" -Recurse -Force -ErrorAction SilentlyContinue

			$HwReqChkPath = "$AppCompatBase\HwReqChk"
			if (-not (Test-Path $HwReqChkPath)) {
				New-Item -Path $HwReqChkPath -Force | Out-Null
			}
			Set-ItemProperty -Path $HwReqChkPath -Name "HwReqChkVars" -Type MultiString -Force -Value @(
				"SQ_SecureBootCapable=TRUE",
				"SQ_SecureBootEnabled=TRUE",
				"SQ_TpmVersion=2",
				"SQ_RamMB=8192"
			)

			$MoSetupPath = "HKLM:\SYSTEM\Setup\MoSetup"
			if (-not (Test-Path $MoSetupPath)) {
				New-Item -Path $MoSetupPath -Force | Out-Null
			}
			Set-ItemProperty -Path $MoSetupPath -Name "AllowUpgradesWithUnsupportedTPMOrCPU" -Value 1 -Type DWord -Force

			Write-Log "Hardware bypass registry keys applied" -Level "SUCCESS"

			# Build setup arguments. /product server is an undocumented best-effort
			# workaround that lowers minimum-requirements gating to Windows Server
			# thresholds. Microsoft has been patching it (blocked in newer 24H2/25H2
			# builds), so the registry bypass applied above is what reliably does the
			# work; /product server is kept only as a harmless extra nudge.
			$SetupArgs = [System.Collections.ArrayList]@("/auto", "Upgrade")
			if (-not $ShowProgress) {
				$SetupArgs.Add("/quiet") | Out-Null
			}
			$SetupArgs.AddRange(@(
				"/product", "server",
				"/DynamicUpdate", "Disable",
				"/ShowOOBE", "None",
				"/Telemetry", "Disable",
				"/MigrateDrivers", "All",
				"/Compat", "IgnoreWarning",
				"/copylogs", "C:\IT",
				"/EULA", "Accept"
			))

			# Fallback args drop switches some builds reject (used as a last-ditch retry).
			$FallbackArgs = [System.Collections.ArrayList]@("/auto", "Upgrade")
			if (-not $ShowProgress) {
				$FallbackArgs.Add("/quiet") | Out-Null
			}
			$FallbackArgs.AddRange(@(
				"/DynamicUpdate", "Disable",
				"/ShowOOBE", "None",
				"/Compat", "IgnoreWarning",
				"/copylogs", "C:\IT",
				"/EULA", "Accept"
			))

			# Attempt 1: run setup.exe untouched. No DLL injection on the first try
			# so a clean install path stays unbroken when DLLs are not actually the issue.
			Write-Log "Starting Windows 11 upgrade..."
			Write-Log "Setup arguments: $($SetupArgs -join ' ')"
			$SetupProcess = Start-Process -FilePath $SetupPath -ArgumentList $SetupArgs -Wait -PassThru
			$ExitInfo = Get-SetupExitInfo -ExitCode $SetupProcess.ExitCode

			if ($SetupProcess.ExitCode -eq 0) {
				Write-Log "Setup completed successfully" -Level "SUCCESS"
				$Result.Success = $true
				return $Result
			}

			Write-Log "Setup exited with code 0x$("{0:X8}" -f $SetupProcess.ExitCode): $($ExitInfo.Message)" -Level "WARNING"

			$IsKnownDllError = ($SetupProcess.ExitCode -eq [int]0x8007007F) -or ($SetupProcess.ExitCode -eq [int]0xC06D007F)
			$IsUnknownCode   = -not $SetupExitCodes.ContainsKey($SetupProcess.ExitCode)
			$IsDllOrUnknown  = $IsKnownDllError -or $IsUnknownCode

			if ($IsDllOrUnknown -and -not $NoDllSeeding) {
				if ($IsKnownDllError) {
					Write-Log "Exit code matches a known DLL version mismatch -- attempting DLL seeding retry." -Level "WARNING"
				} else {
					Write-Log "Unknown exit code -- attempting DLL seeding retry as a precaution." -Level "WARNING"
				}

				Invoke-DllSeed

				if ($script:WdscoreSeeded -or $script:WimgapiSeeded) {
					# Drop stale $WINDOWS.~BT cache so setup picks up the seeded DLLs.
					Clear-WindowsBT

					# Attempt 2: same args, with seeded DLLs
					Write-Log "Retrying setup with seeded DLLs..."
					$SetupProcess = Start-Process -FilePath $SetupPath -ArgumentList $SetupArgs -Wait -PassThru
					$ExitInfo = Get-SetupExitInfo -ExitCode $SetupProcess.ExitCode

					if ($SetupProcess.ExitCode -eq 0) {
						Write-Log "Setup completed successfully (after DLL seeding)" -Level "SUCCESS"
						$Result.Success = $true
						return $Result
					}

					Write-Log "Setup exited with code 0x$("{0:X8}" -f $SetupProcess.ExitCode): $($ExitInfo.Message)" -Level "WARNING"

					# Attempt 3: fallback args, still with seeded DLLs
					Write-Log "Retrying with minimal arguments..." -Level "WARNING"
					Write-Log "Fallback setup arguments: $($FallbackArgs -join ' ')"
					$SetupProcess = Start-Process -FilePath $SetupPath -ArgumentList $FallbackArgs -Wait -PassThru
					$ExitInfo = Get-SetupExitInfo -ExitCode $SetupProcess.ExitCode

					if ($SetupProcess.ExitCode -eq 0) {
						Write-Log "Setup completed successfully (fallback arguments)" -Level "SUCCESS"
						$Result.Success = $true
						return $Result
					}

					Write-Log "Setup failed with code 0x$("{0:X8}" -f $SetupProcess.ExitCode): $($ExitInfo.Message)" -Level "ERROR"
					Write-Log "DLL seeding retries failed -- reverting Win10 DLLs from backup." -Level "WARNING"
					Restore-SeededDlls
				} else {
					Write-Log "No DLLs were seeded (sources missing or already matching) -- skipping retry." -Level "WARNING"
				}
			} elseif ($IsDllOrUnknown) {
				# Reached only when -NoDllSeeding suppressed the seeding branch above.
				Write-Log "Exit code suggests a DLL version mismatch, but -NoDllSeeding was specified -- skipping DLL seeding and System32 modification." -Level "WARNING"
			} elseif ($ExitInfo.Retryable) {
				# Retryable but not DLL-related: retry with fallback args, no seeding.
				Write-Log "Retrying with minimal arguments..." -Level "WARNING"
				Write-Log "Fallback setup arguments: $($FallbackArgs -join ' ')"
				$SetupProcess = Start-Process -FilePath $SetupPath -ArgumentList $FallbackArgs -Wait -PassThru
				$ExitInfo = Get-SetupExitInfo -ExitCode $SetupProcess.ExitCode

				if ($SetupProcess.ExitCode -eq 0) {
					Write-Log "Setup completed successfully (fallback arguments)" -Level "SUCCESS"
					$Result.Success = $true
					return $Result
				}

				Write-Log "Setup failed with code 0x$("{0:X8}" -f $SetupProcess.ExitCode): $($ExitInfo.Message)" -Level "ERROR"
			} else {
				Write-Log "Exit code is terminal -- skipping retry." -Level "ERROR"
			}

			# Surface setup error log lines to help identify the specific failing DLL/function
			$setuperrPaths = @(
				"C:\IT\Sources\Panther\setuperr.log",
				"C:\IT\setuperr.log"
			)
			foreach ($ErrLogPath in $setuperrPaths) {
				if (Test-Path $ErrLogPath) {
					$hits = Select-String -Path $ErrLogPath -Pattern "0x8007007F|GetProcAddress|ERROR_PROC_NOT_FOUND|\.dll" -ErrorAction SilentlyContinue |
						Select-Object -Last 8
					if ($hits) {
						Write-Log "Setup error log excerpts ($ErrLogPath):" -Level "WARNING"
						foreach ($hit in $hits) { Write-Log "  $($hit.Line.Trim())" -Level "WARNING" }
					}
					break
				}
			}

			return $Result
		} catch {
			Write-Log "Setup execution failed: $($_.Exception.Message)" -Level "ERROR"
			if ($script:WdscoreSeeded -or $script:WimgapiSeeded) {
				Restore-SeededDlls
			}
			return $Result
		}
	}
	#endregion

	#region Pre-flight
	# Ensure $ITFolder is set
	if (-not $Global:ITFolder) { $Global:ITFolder = "$env:SystemDrive\IT" }

	# Check for admin privileges
	if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
		[Security.Principal.WindowsBuiltInRole]"Administrator")) {
		Write-Host "[ERROR]   This function requires administrative privileges." -ForegroundColor Red
		return
	}

	# Set up log file for structured logging
	$LogFolder = Join-Path $ITFolder "Logs"
	if (-not (Test-Path $LogFolder)) {
		New-Item -Path $LogFolder -ItemType Directory -Force | Out-Null
	}
	if (-not $LogPath) {
		$LogPath = Join-Path $LogFolder "Win11Setup_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
	}
	$script:LogFile = $LogPath

	Write-Log "Starting Update-WindowsTo11"
	Write-Log "Log file: $($script:LogFile)"
	#endregion

	#region Version Check
	$os = Get-CimInstance Win32_OperatingSystem
	$buildNumber = [int]$os.BuildNumber
	$osCaption = $os.Caption

	# Target release: Windows 11 26H2 (build 26300). 25H2 (26200) and earlier are upgraded.
	if (-not $Force -and $osCaption -match 'Windows 11' -and $buildNumber -ge 26300) {
		Write-Log "Already running Windows 11 26H2+ (Build $buildNumber) -- no upgrade needed." -Level "SUCCESS"
		return
	}

	if ($Force) {
		Write-Log "Force specified -- skipping version check. Current: $osCaption (Build $buildNumber)" -Level "WARNING"
	}
	#endregion

	#region Scheduled Execution
	if ($PSBoundParameters.ContainsKey('ScheduleAt')) {
		# Capture current time once to avoid TOCTOU issues at midnight
		$now = Get-Date

		# If only a time was given and it's already past, assume tomorrow
		if ($ScheduleAt -le $now) {
			if ($ScheduleAt.Date -eq $now.Date) {
				$ScheduleAt = $ScheduleAt.AddDays(1)
				Write-Log "Specified time already passed today -- scheduling for tomorrow: $($ScheduleAt.ToString('g'))" -Level "WARNING"
			} else {
				Write-Log "ScheduleAt value '$($ScheduleAt.ToString('g'))' is in the past." -Level "ERROR"
				return
			}
		}

		# Build forwarded parameters from $PSBoundParameters (escape single quotes for safety)
		$ExcludeParams = @('ScheduleAt', 'ScheduledTaskName')
		$ForwardedParams = @()
		foreach ($key in $PSBoundParameters.Keys) {
			if ($key -in $ExcludeParams) { continue }
			$val = $PSBoundParameters[$key]
			# A bound switch is a [switch] (SwitchParameter), not a [bool], in $PSBoundParameters;
			# emit the bare -Name only -- "-Name 'True'" would misbind as a positional value.
			if ($val -is [switch] -or $val -is [bool]) {
				if ($val) { $ForwardedParams += "-$key" }
			} elseif ($val -is [array]) {
				$escaped = ($val | ForEach-Object { "'$($_ -replace "'", "''")'" }) -join ','
				$ForwardedParams += "-$key @($escaped)"
			} else {
				$escaped = "$val" -replace "'", "''"
				$ForwardedParams += "-$key '$escaped'"
			}
		}
		$ParamString = $ForwardedParams -join ' '

		# Self-clean by unregistering first so the task does not linger in Task Scheduler.
		# Deleting a scheduled task does not interrupt the running process, so the loader
		# and Update-WindowsTo11 call still execute as normal.
		$TaskCommand = "Unregister-ScheduledTask -TaskName '$ScheduledTaskName' -Confirm:`$false -ErrorAction SilentlyContinue; irm ps.mauletech.com | iex; Update-WindowsTo11 $ParamString"

		# Check for existing task with the same name
		$existingTask = Get-ScheduledTask -TaskName $ScheduledTaskName -ErrorAction SilentlyContinue
		if ($existingTask) {
			Write-Log "Scheduled task '$ScheduledTaskName' already exists -- replacing it." -Level "WARNING"
			Unregister-ScheduledTask -TaskName $ScheduledTaskName -Confirm:$false -ErrorAction Stop
		}

		# Use -EncodedCommand to avoid all quoting/injection issues in the scheduled task
		$encodedCmd = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($TaskCommand))
		$Action  = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $encodedCmd"
		$Trigger = New-ScheduledTaskTrigger -Once -At $ScheduleAt
		# WakeToRun wakes the machine from sleep/hibernate at the scheduled time. The
		# task starts on AC power only (DisallowStartIfOnBatteries stays True, since
		# -AllowStartIfOnBatteries is not passed), but -DontStopIfGoingOnBatteries keeps
		# a long upgrade running once started even if the machine is later unplugged.
		# 10-hour ExecutionTimeLimit is a safety cap. WakeToRun needs the active power
		# plan's "Allow wake timers" enabled to fire, and cannot power on a shut-down PC.
		$Settings = New-ScheduledTaskSettingsSet -WakeToRun -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 10)
		$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

		try {
			Register-ScheduledTask -TaskName $ScheduledTaskName -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -ErrorAction Stop | Out-Null
			Write-Log "Windows 11 upgrade scheduled for $($ScheduleAt.ToString('f'))" -Level "SUCCESS"
			Write-Log "Task name: $ScheduledTaskName -- visible in Task Scheduler"
			Write-Log "To cancel: Unregister-ScheduledTask -TaskName '$ScheduledTaskName' -Confirm:`$false"
			# WakeToRun only fires if the active power plan allows wake timers, so ensure
			# the AC (plugged-in) "Allow wake timers" value is Enabled (1). "Important Wake
			# Timers Only" (2) does NOT wake the machine for a normal scheduled task. The
			# task starts on AC only, so set just the AC value and leave DC untouched.
			try {
				$WakeTimerGuid = 'bd3b718a-0680-4d9d-8ab2-e1d2b4ac806d'  # Allow wake timers (under SUB_SLEEP)
				$WakeAcIndex = $null
				$WtAcLine = (& powercfg /query SCHEME_CURRENT SUB_SLEEP $WakeTimerGuid 2>$null) |
					Where-Object { $_ -match 'Current AC Power Setting Index' } | Select-Object -First 1
				if ($WtAcLine -and ($WtAcLine -match '0x([0-9a-fA-F]+)')) {
					$WakeAcIndex = [Convert]::ToInt32($Matches[1], 16)
				}
				if ($WakeAcIndex -eq 1) {
					Write-Log "Allow wake timers already enabled (AC); the machine can wake for this task."
				} else {
					if ($null -eq $WakeAcIndex) { $WtState = 'unreadable' }
					elseif ($WakeAcIndex -eq 0) { $WtState = 'Disabled' }
					elseif ($WakeAcIndex -eq 2) { $WtState = 'Important Wake Timers Only' }
					else { $WtState = "index $WakeAcIndex" }
					Write-Log "Allow wake timers is '$WtState' on AC; enabling it so the task can wake the machine." -Level "WARNING"
					& powercfg /setacvalueindex SCHEME_CURRENT SUB_SLEEP $WakeTimerGuid 1 2>$null
					$WtScheme = ((& powercfg /getactivescheme 2>$null) -join ' ')
					if ($WtScheme -match '([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})') {
						& powercfg /setactive $Matches[1] 2>$null
					}
					Write-Log "Allow wake timers enabled on AC power for the active plan." -Level "SUCCESS"
				}
				Write-Log "Reminder: the BIOS/UEFI must also permit wake timers; check pending wakes with 'powercfg /waketimers'."
			} catch {
				Write-Log "Could not verify or enable wake timers: $($_.Exception.Message). The task may not wake the machine from sleep." -Level "WARNING"
			}
			return
		} catch {
			Write-Log "Failed to create scheduled task: $($_.Exception.Message)" -Level "ERROR"
			return
		}
	}
	#endregion

	#region Eligibility Checks
	$cs = Get-CimInstance Win32_ComputerSystem
	$elig = [ordered]@{
		OS              = $osCaption
		OSVersion       = $os.Version
		Architecture    = $os.OSArchitecture
		Manufacturer    = $cs.Manufacturer
		RAM_GB          = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
		FreeSysDrive_GB = [math]::Round((Get-PSDrive -Name $env:SystemDrive.TrimEnd(':')).Free / 1GB, 1)
		TPM_Present     = $false
		TPM_Ready       = $false
		TPM_VersionOK   = $false
		SecureBoot      = $false
	}

	# TPM detection. Win32_Tpm.SpecVersion is the authoritative source for the
	# TPM 1.2 vs 2.0 distinction (Microsoft's PC Health Check and tpm.msc both
	# read this field). Get-Tpm.ManufacturerVersion returns the chip *firmware*
	# version (e.g. "7.85.4555.5" for AMD fTPM, "404.04.0.0" for Intel PTT),
	# not the spec version, so checking it against ^2\. is unreliable.
	try {
		$win32Tpm = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
		if ($win32Tpm) {
			$elig.TPM_Present = $true
			if ($win32Tpm.SpecVersion) {
				# SpecVersion is comma-separated, e.g. "2.0, 0, 1.59" -- first token is the TCG spec
				$specToken = ($win32Tpm.SpecVersion -split ',')[0].Trim()
				$elig.TPM_VersionOK = $specToken -match '^2\.'
			}
		}
	} catch {
		# Win32_Tpm namespace not available -- TPM driver may not be loaded.
		# Fall through to Get-Tpm below.
	}

	# Layer Get-Tpm on top for TpmReady status, and as a presence fallback when
	# the Win32_Tpm WMI query fails.
	try {
		$tpm = Get-Tpm -ErrorAction Stop
		if ($tpm) {
			if (-not $elig.TPM_Present) { $elig.TPM_Present = [bool]$tpm.TpmPresent }
			$elig.TPM_Ready = [bool]$tpm.TpmReady
		}
	} catch {}

	# Secure Boot detection
	try {
		$elig.SecureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
	} catch {}

	Write-Log "Eligibility snapshot:"
	$elig.GetEnumerator() | ForEach-Object {
		Write-Host ("   - {0}: {1}" -f $_.Key, $_.Value)
		Add-Content -Path $script:LogFile -Value ("   {0}: {1}" -f $_.Key, $_.Value) -ErrorAction SilentlyContinue
	}

	# Warnings (non-blocking)
	if ($elig.OS -notmatch 'Windows 10' -and $elig.OS -notmatch 'Windows 11') {
		Write-Log "This script is intended for Windows 10/11 upgrades. Current OS: $($elig.OS)" -Level "WARNING"
	}
	if ($elig.RAM_GB -lt 4) {
		Write-Log "RAM under 4 GB may block the upgrade." -Level "WARNING"
	}

	# Disk space check with auto-cleanup
	if ($elig.FreeSysDrive_GB -lt 32) {
		Write-Log "Low free space ($($elig.FreeSysDrive_GB) GB). Attempting cleanup..." -Level "WARNING"
		try {
			if (Get-Command Start-CleanupOfSystemDrive -ErrorAction SilentlyContinue) {
				Start-CleanupOfSystemDrive
				$elig.FreeSysDrive_GB = [math]::Round((Get-PSDrive -Name $env:SystemDrive.TrimEnd(':')).Free / 1GB, 1)
				Write-Log "Free space after cleanup: $($elig.FreeSysDrive_GB) GB"
			} else {
				Write-Log "Start-CleanupOfSystemDrive not available. Ensure sufficient space manually." -Level "WARNING"
			}
		} catch {
			Write-Log "Cleanup failed: $($_.Exception.Message)" -Level "WARNING"
		}
	}

	# Dell BIOS remediation: when TPM and/or Secure Boot are missing on Dell hardware,
	# try to flip them in BIOS via DellBIOSProvider. Both Set-Item calls only queue the
	# change; the kernel won't reflect it until reboot, so we reboot ONCE after attempting
	# both and resume the upgrade via AfterRebootScript.
	$NeedsTpmFix        = (-not $elig.TPM_Present -or -not $elig.TPM_VersionOK)
	$NeedsSecureBootFix = (-not $elig.SecureBoot)
	$IsDellHardware     = $elig.Manufacturer -match 'Dell|Alienware'

	if (($NeedsTpmFix -or $NeedsSecureBootFix) -and $IsDellHardware) {
		$DellBiosChanged = $false

		# TPM remediation
		if ($NeedsTpmFix -and (Get-Command Enable-DellTPM -ErrorAction SilentlyContinue)) {
			Write-Log "TPM 2.0 not detected on Dell hardware ($($elig.Manufacturer)). Attempting Enable-DellTPM..." -Level "WARNING"
			try {
				Enable-DellTPM
				# Re-check kernel TPM state. The BIOS change may not take effect until reboot.
				try {
					$tpm = Get-Tpm -ErrorAction Stop
					if ($tpm) {
						$elig.TPM_Present = [bool]$tpm.TpmPresent
						$elig.TPM_Ready   = [bool]$tpm.TpmReady
					}
					$w32 = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
					if ($w32 -and $w32.SpecVersion) {
						$specToken = ($w32.SpecVersion -split ',')[0].Trim()
						$elig.TPM_VersionOK = $specToken -match '^2\.'
					}
				} catch {}

				# If still not detected by the kernel, check whether the BIOS-level setting
				# is now Enabled (queued for next boot). Try discrete TPM first, then PTT.
				if (-not $elig.TPM_Present -or -not $elig.TPM_VersionOK) {
					$DellTpm = Get-Item -Path DellSmbios:\TpmSecurity\Tpm -ErrorAction SilentlyContinue
					if (-not $DellTpm) {
						$DellTpm = Get-Item -Path DellSmbios:\AdvancedBootOptions\PttSwitch -ErrorAction SilentlyContinue
					}
					if ($DellTpm -and ($DellTpm.CurrentValue -eq 'Enabled' -or $DellTpm.CurrentValue -eq 'On')) {
						$DellBiosChanged = $true
					}
				}
			} catch {
				Write-Log "Enable-DellTPM failed: $($_.Exception.Message)." -Level "WARNING"
			}

			if ($elig.TPM_Present -and $elig.TPM_VersionOK) {
				Write-Log "TPM 2.0 is now detected." -Level "SUCCESS"
			}
		}

		# Secure Boot remediation
		if ($NeedsSecureBootFix -and (Get-Command Enable-DellSecureBoot -ErrorAction SilentlyContinue)) {
			Write-Log "Secure Boot disabled on Dell hardware ($($elig.Manufacturer)). Attempting Enable-DellSecureBoot..." -Level "WARNING"
			try {
				Enable-DellSecureBoot
				try {
					$elig.SecureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
				} catch {}
				if (-not $elig.SecureBoot) {
					$DellSb = Get-Item -Path DellSmbios:\SecureBoot\SecureBoot -ErrorAction SilentlyContinue
					if ($DellSb -and $DellSb.CurrentValue -eq 'Enabled') {
						$DellBiosChanged = $true
					}
				}
			} catch {
				Write-Log "Enable-DellSecureBoot failed: $($_.Exception.Message)." -Level "WARNING"
			}

			if ($elig.SecureBoot) {
				Write-Log "Secure Boot is now enabled." -Level "SUCCESS"
			}
		}

		# Single reboot if either BIOS setting was flipped and a reboot is needed.
		if ($DellBiosChanged) {
			if (Get-Command Restart-ComputerSafely -ErrorAction SilentlyContinue) {
				Write-Log "Dell BIOS prerequisites updated; rebooting to apply and resuming Update-WindowsTo11 after restart." -Level "WARNING"
				$ResumeArgs = "-Force -ShowProgress -Verbose"
				if ($NoDllSeeding) { $ResumeArgs += " -NoDllSeeding" }
				Restart-ComputerSafely -Force -AfterRebootScript "Update-WindowsTo11 $ResumeArgs"
				return
			} else {
				Write-Log "Restart-ComputerSafely not available -- please reboot manually and re-run Update-WindowsTo11. Bypass will be attempted via registry for now." -Level "WARNING"
			}
		}
	}

	# Fallback warnings: log only what is still missing after any remediation attempt.
	if (-not $elig.TPM_Present -or -not $elig.TPM_VersionOK) {
		Write-Log "TPM 2.0 not detected. Bypass will be attempted via registry." -Level "WARNING"
	}
	if (-not $elig.SecureBoot) {
		Write-Log "Secure Boot not detected. Bypass will be attempted via registry." -Level "WARNING"
	}
	#endregion

	#region Policy Blocker Detection
	$wuPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
	$auPolicy = Join-Path $wuPolicy 'AU'

	try {
		$wsus = Get-ItemProperty -Path $wuPolicy -Name WUServer -ErrorAction SilentlyContinue
		if ($wsus) {
			Write-Log "WSUS detected: $($wsus.WUServer)"
		}

		$trlv = Get-ItemProperty -Path $wuPolicy -Name TargetReleaseVersion -ErrorAction SilentlyContinue
		$trlvInfo = Get-ItemProperty -Path $wuPolicy -Name TargetReleaseVersionInfo -ErrorAction SilentlyContinue
		if ($trlv -and $trlv.TargetReleaseVersion -eq 1) {
			Write-Log "TargetReleaseVersion pin is set (Value: '$($trlvInfo.TargetReleaseVersionInfo)'). This can block feature upgrades." -Level "WARNING"
		}

		$defer = Get-ItemProperty -Path $auPolicy -Name DeferFeatureUpdatesPeriodInDays -ErrorAction SilentlyContinue
		if ($defer) {
			Write-Log "Feature update deferral set to $($defer.DeferFeatureUpdatesPeriodInDays) days." -Level "WARNING"
		}
	} catch {}
	#endregion

	#region Main Upgrade Logic
	$SetupSuccessful = $false
	$BitLockerWasSuspended = $false
	$IsoPath = $null
	$TempFidoScript = $null
	$ExistingISO = $null
	$MountedIsoPath = $null

	try {
		# --- Attempt 1: Network share (skipped when -DownloadUrl is provided) ---
		$NetworkSetupPath = $null
		if (-not $DownloadUrl) {
			foreach ($Path in $NetworkPaths) {
				# ISO entries are handled in the ISO stage below
				if ($Path -like '*.iso') { continue }
				Write-Log "Checking network path: $Path"
				if (Test-Path $Path -ErrorAction SilentlyContinue) {
					$NetworkSetupPath = $Path
					Write-Log "Found network setup: $NetworkSetupPath" -Level "SUCCESS"
					break
				}
			}

			if ($NetworkSetupPath -and -not $DownloadOnly) {
				Write-Log "Using network installation" -Level "SUCCESS"
				$SetupResult = Start-Win11Setup -SetupPath $NetworkSetupPath -ShowProgress:$ShowProgress -NoDllSeeding:$NoDllSeeding
				$SetupSuccessful = $SetupResult.Success
				if ($SetupResult.BitLockerSuspended) { $BitLockerWasSuspended = $true }
			}
		}

		# --- Attempt 2: ISO download (fallback or DownloadOnly or DownloadUrl) ---
		if (-not $SetupSuccessful -or $DownloadOnly) {
			if ($DownloadOnly) {
				Write-Log "DownloadOnly mode -- proceeding with ISO download" -Level "SUCCESS"
			} elseif ($DownloadUrl) {
				Write-Log "Using provided download URL for ISO..." -Level "SUCCESS"
			} elseif ($NetworkSetupPath) {
				Write-Log "Network setup failed. Falling back to ISO download..." -Level "WARNING"
			} else {
				Write-Log "No usable network path found. Falling back to ISO download..." -Level "WARNING"
			}

			# Check for an existing ISO first. Only a 26H2 ISO counts: an older one left
			# over in Downloads (e.g. 25H2) would reinstall the release the machine is on.
			Write-Log "Checking for existing Windows 11 26H2 ISO in $ITFolder\Downloads..."
			$ExistingISO = Get-ChildItem -Path "$ITFolder\Downloads" -Filter "Win11_26H2*.iso" -ErrorAction SilentlyContinue |
				Where-Object { $_.Length -gt 4GB } |
				Sort-Object LastWriteTime -Descending |
				Select-Object -First 1

			if ($ExistingISO) {
				$IsoPath = $ExistingISO.FullName
				$IsoSizeGB = [math]::Round($ExistingISO.Length / 1GB, 2)
				Write-Log "Found existing ISO: $IsoPath ($IsoSizeGB GB) -- skipping download" -Level "SUCCESS"
			}

			# Next, copy an ISO from a network share (skipped when -DownloadUrl is provided)
			if (-not $IsoPath -and -not $DownloadUrl) {
				foreach ($Path in ($NetworkPaths | Where-Object { $_ -like '*.iso' })) {
					Write-Log "Checking network ISO: $Path"
					if (-not (Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction SilentlyContinue)) { continue }

					$DownloadsFolder = "$ITFolder\Downloads"
					if (-not (Test-Path -LiteralPath $DownloadsFolder)) {
						New-Item -Path $DownloadsFolder -ItemType Directory -Force | Out-Null
					}
					$LocalIso = Join-Path $DownloadsFolder (Split-Path -Path $Path -Leaf)
					# Copy under a temporary name and rename only once complete, so a copy
					# cut short (reboot, killed task) never leaves a partial file that a
					# later run would pick up as a good existing ISO.
					$PartialIso = "$LocalIso.partial"
					try {
						Write-Log "Copying ISO from network share to $LocalIso (this may take a while)..."
						Copy-Item -LiteralPath $Path -Destination $PartialIso -Force -ErrorAction Stop
						Move-Item -LiteralPath $PartialIso -Destination $LocalIso -Force -ErrorAction Stop
						$IsoPath = $LocalIso
						Write-Log "ISO copied from network share: $IsoPath" -Level "SUCCESS"
						break
					} catch {
						Write-Log "Failed to copy network ISO: $($_.Exception.Message)" -Level "WARNING"
						Remove-Item -LiteralPath $PartialIso -Force -ErrorAction SilentlyContinue
					}
				}
			}

			if (-not $IsoPath) {
				Write-Log "No suitable existing ISO found. Downloading..."

				$UsedMirrorFallback = $false
				if ($DownloadUrl) {
					# Use the manually-provided download URL directly
					Write-Log "Using user-provided download URL: $DownloadUrl" -Level "SUCCESS"
					$Win11URL = $DownloadUrl
				} else {
					# Get download URL via Fido
					$TempFidoScript = Join-Path $env:TEMP "Fido_$(Get-Date -Format 'yyyyMMddHHmmss').ps1"
					$FidoUrl = "https://github.com/pbatard/Fido/raw/refs/heads/master/Fido.ps1"

					Write-Log "Downloading Fido script for ISO URL generation..."
					$null = Get-FileDownload -URL $FidoUrl -SaveToFolder (Split-Path $TempFidoScript -Parent) -ShowProgress:$ShowProgress
					# Rename to our temp name if needed
					$DownloadedFido = Join-Path (Split-Path $TempFidoScript -Parent) "Fido.ps1"
					if (Test-Path $DownloadedFido) {
						if ($DownloadedFido -ne $TempFidoScript) {
							Move-Item -Path $DownloadedFido -Destination $TempFidoScript -Force
						}
					} else {
						throw "Failed to download Fido script"
					}

					Write-Log "Generating Windows 11 download URL via Fido..."
					# Wrap Fido so any failure (param binding, network, GitHub layout change)
					# falls through to the mirror below instead of aborting the whole upgrade.
					$Win11URL = $null
					try {
						$FidoOutput = & $TempFidoScript -Win "Windows 11" -Rel "26H2" -Ed "Pro" -Lang "English" -Arch "x64" -PlatformArch "x64" -GetUrl -Locale "en-US"
						# Fido may emit multiple lines; extract the last one as the URL
						$Win11URL = if ($FidoOutput -is [array]) { $FidoOutput[-1] } else { $FidoOutput }
					} catch {
						Write-Log "Fido invocation failed: $($_.Exception.Message)" -Level "WARNING"
					}
					# Fido prints errors (e.g. an unknown release) as plain text, so only
					# accept an https URL; anything else falls through to the mirror.
					$Win11URL = "$Win11URL".Trim()
					if ($Win11URL -and $Win11URL -notmatch '^https://') {
						Write-Log "Fido did not return a URL (got: $Win11URL)" -Level "WARNING"
						$Win11URL = $null
					}

					if (-not $Win11URL) {
						Write-Log "Fido failed to generate URL. Using MauleTech mirror as fallback." -Level "WARNING"
						$Win11URL = "https://files.mauletech.com/files/ISOs/Win11_26H2_English_x64.iso?dl"
						$UsedMirrorFallback = $true
					}
				}

				Write-Log "Downloading Windows 11 ISO (this may take a while)..."
				$DownloadArgs = @{
					URL          = $Win11URL
					SaveToFolder = "$ITFolder\Downloads"
					ShowProgress = $ShowProgress.IsPresent
				}
				if ($UsedMirrorFallback) {
					# Only validate checksum when using the known MauleTech mirror
					$DownloadArgs.Checksum     = "BD4307DF32BC8AF33B39CCECB1174AEB345386630F89A2B86C7A4E36B55EA650"
					$DownloadArgs.ChecksumType = "SHA256"
				}
				$DownloadResult = Get-FileDownload @DownloadArgs

				# Get-FileDownload returns the path(s) -- grab the last element
				if ($DownloadResult -is [array]) {
					$IsoPath = $DownloadResult[-1]
				} else {
					$IsoPath = $DownloadResult
				}

				if (-not $IsoPath -or -not (Test-Path $IsoPath)) {
					throw "ISO download failed or file not found"
				}

				Write-Log "ISO downloaded: $IsoPath" -Level "SUCCESS"
			}

			# DownloadOnly stops here
			if ($DownloadOnly) {
				Write-Log "DownloadOnly complete. ISO location: $IsoPath" -Level "SUCCESS"
				$SetupSuccessful = $true
			} else {
				# Mount and run setup from ISO
				Write-Log "Mounting ISO..."
				$MountResult = Mount-DiskImage -ImagePath $IsoPath -PassThru -ErrorAction Stop
				$MountedIsoPath = $IsoPath
				# Brief delay to allow volume registration after mount
				Start-Sleep -Seconds 3
				$DriveLetter = ($MountResult | Get-Volume).DriveLetter
				# Fallback query in case piped Get-Volume returns null
				if (-not $DriveLetter) {
					$DriveLetter = (Get-DiskImage -ImagePath $IsoPath | Get-Volume).DriveLetter
				}

				if (-not $DriveLetter) {
					throw "Failed to get drive letter for mounted ISO"
				}

				Write-Log "ISO mounted to ${DriveLetter}:" -Level "SUCCESS"
				$SetupPath = "${DriveLetter}:\setup.exe"

				$SetupResult = Start-Win11Setup -SetupPath $SetupPath -ShowProgress:$ShowProgress -NoDllSeeding:$NoDllSeeding
				$SetupSuccessful = $SetupResult.Success
				if ($SetupResult.BitLockerSuspended) { $BitLockerWasSuspended = $true }

				Write-Log "Dismounting ISO..."
				try {
					Dismount-DiskImage -ImagePath $IsoPath -ErrorAction Stop
					$MountedIsoPath = $null
					Write-Log "ISO dismounted" -Level "SUCCESS"
				} catch {
					Write-Log "Failed to dismount ISO: $($_.Exception.Message)" -Level "WARNING"
				}
			}
		}
	} catch {
		Write-Log "Critical error: $($_.Exception.Message)" -Level "ERROR"
	} finally {
		# Dismount ISO if still mounted (exception safety)
		if ($MountedIsoPath) {
			try {
				Dismount-DiskImage -ImagePath $MountedIsoPath -ErrorAction SilentlyContinue
				Write-Log "ISO dismounted during cleanup" -Level "WARNING"
			} catch {}
		}

		# Restore BitLocker if it was suspended and the upgrade failed
		if ($BitLockerWasSuspended -and -not $SetupSuccessful) {
			try {
				Resume-BitLocker -MountPoint "C:" -ErrorAction Stop
				Write-Log "BitLocker re-enabled after failed upgrade" -Level "SUCCESS"
			} catch {
				Write-Log "Failed to re-enable BitLocker: $($_.Exception.Message)" -Level "WARNING"
			}
		}

		# Cleanup temp Fido script (both the renamed and original copies)
		if ($TempFidoScript -and (Test-Path $TempFidoScript)) {
			Remove-Item $TempFidoScript -Force -ErrorAction SilentlyContinue
		}
		$OriginalFido = Join-Path $env:TEMP "Fido.ps1"
		if (Test-Path $OriginalFido) {
			Remove-Item $OriginalFido -Force -ErrorAction SilentlyContinue
		}

		# Cleanup ISO only on success (preserve on failure for retry); never cleanup in DownloadOnly mode
		if ($SetupSuccessful -and (-not $DownloadOnly) -and $IsoPath -and ($null -eq $ExistingISO)) {
			if (Test-Path $IsoPath) {
				Write-Log "Cleaning up downloaded ISO..."
				Remove-Item $IsoPath -Force -ErrorAction SilentlyContinue
			}
		} elseif (-not $SetupSuccessful -and $IsoPath -and (Test-Path $IsoPath)) {
			Write-Log "Preserving ISO for retry: $IsoPath" -Level "WARNING"
		}

		# Final summary
		if ($SetupSuccessful -and $DownloadOnly) {
			Write-Log "ISO download completed successfully! Location: $IsoPath" -Level "SUCCESS"
		} elseif ($SetupSuccessful) {
			Write-Log "Windows 11 upgrade process completed successfully!" -Level "SUCCESS"
			Write-Log "A restart may be required to finish the upgrade."
		} else {
			Write-Log "Windows 11 upgrade process failed or completed with warnings." -Level "ERROR"
			Write-Log "Check setup logs in C:\IT and log file: $($script:LogFile)"
		}
	}
	#endregion
}

Function Update-WindowTitle ([String] $PassNumber) {
	Write-Host "Changing window title"
		$host.ui.RawUI.WindowTitle = "$SiteCode Provisioning | $env:computername | Pass $PassNumber | Please Wait"
}

# SIG # Begin signature block
# MIIoCgYJKoZIhvcNAQcCoIIn+zCCJ/cCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCB7JtP4JzFkwZ/q
# 1ORt3IW+ls3PCeSEDHPfqgn8p4iTTKCCIRYwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# IB4TSszJqFhe8UmGJxpMHicTJtxWX6RFp58dkFzisKUkMA0GCSqGSIb3DQEBAQUA
# BIICAJnOenSEo65o/9yq7R/ZdG9fnjLImZAEFh2/ky0y+ZKazHXc/NJEPIerSdSI
# rszhxwskBq10Xlq7GQ5w3TBBHcTvKzJgUrsu6dMl6jCNpKTQuxdOIibtTw6F8vvG
# yx6lcy4B2SdkGRbKkyxHX/aKye6qRW7Eepo28LidIYZd70wtMffo6R8Fv3xjl8jp
# Sg1D81nU9j25Wj74VOznCA45rllzk+0CwFW6wSl98hn5A1UUAD/Llbr5CtNzrQGu
# Y4jzBn3rZ/r0HsUVnwgVwq9uYBP0xaqw908G40HRboB/ofPgsSLzq+kvW17aC50o
# 3TxHQZwpMLr5kDGLuo639Y8WEpR0mMjQyESKPbKoeICGWlh8FP08JWeoCkMNF1AW
# HBhzdys1fKR5LM5VGZ8seNCxbowjtfaTVUh+pDNdT2yQmqDNiOcbAaJHYjqP1Kav
# NYqO96hybvXMD7gBdXlmR/aLTESOgGdZZvgLGB8J/Hd+NldzX921I7uftIAd1W4r
# OV2rrnpfGro5IXGqtw9RJ0+Wvw3CPOqo1/xWKvbxF6lnsDT2h2VARln0gn6WgQVh
# tdnbOtwuXunygw+Rie4XF9oT6fvLFdiv82xmlKow1+8ff9/fpy742IbauFouLehI
# rciZka6hTBRTMAfb8zOKPeem7KrM8n09Fn6YXOyws9Hy6jiQoYIDJjCCAyIGCSqG
# SIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRp
# Z2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVT
# dGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIY
# NTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJ
# KoZIhvcNAQkFMQ8XDTI2MTIxNzE5NDgzMVowLwYJKoZIhvcNAQkEMSIEIG14jL2N
# PbeuQTZVz6r39ohCAWxbppkq4a+gfr1fU6LIMA0GCSqGSIb3DQEBAQUABIICAFp0
# JUyoyU5WNPzmngOrNc2fJJM6oXtGoUGMZYh1PkeMnE/8Y2Los6/wsVKWZYMXtSNS
# hrXw0K4nUfgT+lndsIh8O++7nVv+e0l8fYEvFLtuz+0EadN4RCN7P/COdF1/DPXu
# 8KKAa6onxkofFf0QKef6JBpLczZKMSWiJhBZtMhnKIuEHtxsDJndMtQHqy+NOBQv
# XjDHhVocW6WNZfgiI/5Ipew7g+QYuauveiMtIP51awkobyyDbZMTPDfsuEtc4Lb/
# rRitx1rl0i/y14vqaEWl3Jx6KeKIPRmGfJGKYaZEFReVCQsQwFsb1wn2KdLSgxsR
# BBKqEbDpPPx7F/LhAavQDhe1HyPzfcdDslK6gNXpCEA7aXuPK2eTWRLQM7eXVCpj
# yMR69+XQXOYOPbHP5Mt0Xv/Est0vKsGhGcoIsj38ttJSmLm2/ZZsOqXZWthLSuKO
# JyRnhIO59Hk/r42MYdq5JfZNUxKrqeDmnLo786oa9rCzdTZhRekwCIa2D3XZmwUG
# tvZuigQoGsotBsaMU+KcjeH+9i0jCzKgqK43zddApOsjdZNqLaLxZkPow3+iHex3
# rmL/Yqqnie3HwQGWgKHnNgg7u5WLYOEBF2Zuox7QL9Mo7rJNVG/W7U1FKAdUNxqW
# o6hP8qL1dGILJUI7iCauCjKlyPsIcPvSAA1MAEV5
# SIG # End signature block
