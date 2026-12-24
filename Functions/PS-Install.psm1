Function Install-Action1 {
	<#
	.Synopsis
		Installs the Action1 Patch Management Software
	.Description
		Installs Action1 Patch Management Software. Requires a password to decrypt the site configuration.
	.Parameter Code
		The site code identifying which organization's Action1 configuration to use
	.Parameter Password
		The password to decrypt the Action1 site configuration file
	.Notes
		Use Protect-ConfigFile to encrypt an updated Action1.csv before uploading to BinCache.
		Action1.csv columns: Code, Site, Url. Url is the full agent MSI download link
		for that organization, copied from the Action1 console (Agents > Download),
		since Action1 assigns each org its own regional download server.
	#>

	###Require -RunAsAdministrator
	[cmdletbinding()]
	param(
		[string]$Code,
		[string]$Password
	)

	If (-not (Get-Service -Name "A1Agent" -ErrorAction SilentlyContinue)) {
		Write-Host "Installing Action1 patch management."

		if ([string]::IsNullOrEmpty($Password)) {
			Write-Warning "No -Password provided. Check the credential store for 'Powershell Client Install Password' and pass it with -Password."
			return
		}

		# Download and decrypt the encrypted site configuration
		try {
			$DecryptedCsv = Get-DecryptedConfig -Url "https://raw.githubusercontent.com/MauleTech/BinCache/refs/heads/main/Utilities/Action1.enc" -Password $Password
		} catch {
			Write-Error "Failed to download or decrypt site configuration: $_"
			return
		}

		$SiteConfigs = $DecryptedCsv | ConvertFrom-Csv -Delimiter ','

		# If a global variable 'SiteCode' exists, use it
		If (Get-Variable -Name SiteCode -ErrorAction SilentlyContinue) {
			$Code = $SiteCode
			$Silent = $True
		}

		if ([String]::IsNullOrEmpty(($SiteConfigs | Where-Object { $_.Code -eq $Code }).Url)) {
			# Always display the available site codes before prompting
			Write-Host "`nAvailable Site Codes:" -ForegroundColor Cyan
			$SiteConfigs | Where-Object -Property Url -ne "" | Select-Object Code, Site | Format-Table -AutoSize

			# Ensure $Code is provided and valid
			while ($null -eq $Code -or -not ($SiteConfigs | Where-Object { $_.Code -eq $Code })) {
				if ($null -ne $Code) {
					Write-Host "Invalid site code: $Code. Please enter a valid site code." -ForegroundColor Red
				}
				$Code = Read-Host "Enter Site Code"
			}
		}

		# Proceed with installation after validation
		$SiteConfig = $SiteConfigs | Where-Object { $_.Code -eq $Code }
		$InstallURL = $SiteConfig.Url
		$Action1Installer = Get-FileDownload -URL $InstallURL -SaveToFolder $ITFolder\Action1Patches
		$msiPath = $Action1Installer[1]
		$arguments = "/i `"$msiPath`" /quiet /norestart"
		$process = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru

		if ($process.ExitCode -eq 0) {
			Write-Output "Installation of $msiPath completed successfully."
		} else {
			Write-Output "Installation failed with exit code: $($process.ExitCode)"
		}
	} Else {
		Write-Output "A1Agent service is already installed."
	}
}

Function Install-AppDefaults {
	Write-Host "Downloading App Defaults"
	New-Item -ItemType Directory -Force -Path $ITFolder
	(New-Object System.Net.WebClient).DownloadFile('https://files.mauletech.com/AppDefaults.xml?dl', '$ITFolder\AppDefaults.xml')
	Write-Host "Deploying App Defaults"
	Dism.exe /online /import-defaultappassociations:'$ITFolder\AppDefaults.xml'
}

Function Install-Choco {
	Write-Host "Installing Chocolatey"
	$progressPreference = 'silentlyContinue'
	Set-ExecutionPolicy Bypass -Scope Process -Force
	Enable-SSL
	$ChocoInstallScript = Join-Path -Path $ITFolder -ChildPath "GitHub\PWSH\Scripts\Chocolatey\installchoco.ps1"
	& $ChocoInstallScript
}

function Install-ClaudeCode {
	<#
	.SYNOPSIS
		Installs Claude Code system-wide to $ITFolder\ClaudeCode.
	.DESCRIPTION
		Installs Claude Code for all users on the machine:
		1. Asks downloads.claude.ai for the current version on the release channel, and reads
		   that version's release manifest for the SHA256 of claude.exe.
		2. Downloads claude.exe (x64 or ARM64) straight from downloads.claude.ai, then checks
		   its SHA256 against the manifest and its Authenticode signature ("Anthropic, PBC").
		3. Copies it to $ITFolder\ClaudeCode. The folder is locked down so only Administrators
		   and SYSTEM can change it; other users can read and run it. The copy is checked
		   again after it lands.
		4. Adds the folder to the system PATH, keeping existing %VARIABLE% entries intact.
		5. Turns off the built-in background auto-updater for all users (see
		   Set-ClaudeCodeAutoUpdate), so updates come from Update-ClaudeCode.

		This does not run Anthropic's install.ps1, so nothing is installed into the admin's own
		profile, no remote script runs as admin, and changes to that script cannot break this
		function. It runs without prompts, so it works over PowerShell remoting and from RMM.

		The existing install is only replaced once the new claude.exe has passed both checks.
		Each user still signs in separately (credentials are per-user).
	.PARAMETER Force
		Reinstall even if already installed.
	.PARAMETER Channel
		Release channel: latest (every release as it ships) or stable (typically about a week
		behind, skipping releases with major regressions). Defaults to the channel recorded by
		the last install, or latest. Saved in channel.txt next to claude.exe so
		Update-ClaudeCode and Get-ClaudeCodeStatus compare against the same channel.
	.EXAMPLE
		Install-ClaudeCode
	.EXAMPLE
		Install-ClaudeCode -Force
	.EXAMPLE
		Install-ClaudeCode -Channel stable
	.NOTES
		Requires: Administrator privileges, 64-bit Windows 10 1809+ or Server 2019+, PowerShell 5.1+
		Network: downloads.claude.ai
		Reference: https://code.claude.com/docs/en/setup
	.OUTPUTS
		System.Boolean. $true if Claude Code is installed when the function finishes.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[switch]$Force,
		[ValidateSet('latest', 'stable')]
		[string]$Channel
	)

	$Paths = Get-ClaudeCodePath
	$ClaudeFolder = $Paths.ClaudeFolder
	$ClaudeExe = $Paths.ClaudeExe

	if (-not (Test-IsAdmin)) {
		Write-Host "[!] Administrator privileges required for system-wide install." -ForegroundColor Red
		Write-Host "    Run PowerShell as Administrator and try again." -ForegroundColor Yellow
		return $false
	}

	if ((Test-Path -LiteralPath $ClaudeExe) -and -not $Force) {
		Write-Host "[OK] Claude Code is already installed at $ClaudeFolder" -ForegroundColor Green
		Write-Host "    Use -Force to reinstall, or run Start-ClaudeCode to launch." -ForegroundColor Yellow
		return $true
	}

	# Channel: parameter, then the channel saved by the last install, then latest
	if (-not $Channel) {
		$Channel = (Get-ClaudeCodeVersionInfo -ClaudeExe $ClaudeExe -SkipLatest).Channel
	}

	# Files in use cannot be replaced
	$Running = @(Get-Process -Name claude -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -like "$ClaudeFolder\*" })
	if ($Running.Count -gt 0) {
		Write-Host "[!] Claude Code is running from $ClaudeFolder (PID $($Running.Id -join ', '))." -ForegroundColor Red
		Write-Host "    Close every Claude Code session on this machine and try again." -ForegroundColor Yellow
		return $false
	}

	# Platform. A 32-bit PowerShell on 64-bit Windows reports x86 in PROCESSOR_ARCHITECTURE
	# and the real architecture in PROCESSOR_ARCHITEW6432.
	$Arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
	switch ($Arch) {
		'AMD64' { $Platform = 'win32-x64' }
		'ARM64' { $Platform = 'win32-arm64' }
		default {
			Write-Host "[!] Claude Code needs 64-bit Windows (x64 or ARM64). This machine reports: $Arch" -ForegroundColor Red
			return $false
		}
	}
	$BaseUrl = 'https://downloads.claude.ai/claude-code-releases'

	# Add TLS 1.2 (3072) to whatever protocols the session already allows
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]3072

	Write-Host "`n=== Installing Claude Code System-Wide ===" -ForegroundColor Cyan
	Write-Host "Install location: $ClaudeFolder" -ForegroundColor White
	Write-Host "Release channel:  $Channel" -ForegroundColor White

	$TempExe = Join-Path ([System.IO.Path]::GetTempPath()) ("claude-{0}.exe" -f [guid]::NewGuid().ToString('N'))
	$PrevProgress = $ProgressPreference
	try {
		Write-Host "`nStep 1: Looking up the $Channel release..." -ForegroundColor Yellow
		$Version = ([string](Invoke-RestMethod -Uri "$BaseUrl/$Channel" -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop)).Trim()
		if ($Version -notmatch '^\d+\.\d+\.\d+$') {
			throw "Unexpected answer for the $Channel version from downloads.claude.ai. The site may be blocked by a firewall or web filter."
		}
		$Manifest = Invoke-RestMethod -Uri "$BaseUrl/$Version/manifest.json" -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
		$Expected = [string]$Manifest.platforms.$Platform.checksum
		if ($Expected -notmatch '^[0-9a-fA-F]{64}$') { throw "The release manifest for $Version has no SHA256 for $Platform." }
		Write-Host " [OK] Version $Version ($Platform)" -ForegroundColor Green

		Write-Host "`nStep 2: Downloading and verifying claude.exe..." -ForegroundColor Yellow
		# The progress bar slows large downloads a lot in Windows PowerShell 5.1
		$ProgressPreference = 'SilentlyContinue'
		Invoke-WebRequest -Uri "$BaseUrl/$Version/$Platform/claude.exe" -OutFile $TempExe -UseBasicParsing -ErrorAction Stop
		$ProgressPreference = $PrevProgress
		$Actual = (Get-FileHash -LiteralPath $TempExe -Algorithm SHA256).Hash
		if ($Actual -ne $Expected) { throw "SHA256 of the downloaded claude.exe does not match the release manifest. Expected $Expected, got $Actual." }
		Write-Host " [OK] SHA256 matches the release manifest" -ForegroundColor Green
		$Signature = Test-ClaudeCodeSignature -Path $TempExe
		if (-not $Signature.IsValid) { throw "Downloaded claude.exe failed the signature check: $($Signature.Reason)" }
		Write-Host " [OK] Signed by Anthropic, PBC" -ForegroundColor Green

		Write-Host "`nStep 3: Copying to system-wide location..." -ForegroundColor Yellow
		if ((Test-Path -LiteralPath $ClaudeFolder) -and -not (Remove-DirectoryTree -Path $ClaudeFolder)) {
			throw "Could not remove the existing $ClaudeFolder."
		}

		# Administrators and SYSTEM get full control, Users get read and execute, and nothing
		# is inherited from $ITFolder (which may let standard users write). Files copied in
		# afterwards inherit this.
		$Acl = New-Object System.Security.AccessControl.DirectorySecurity
		$Acl.SetAccessRuleProtection($true, $false)
		$Inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
		$Propagate = [System.Security.AccessControl.PropagationFlags]::None
		$Rules = @(
			@('S-1-5-32-544', 'FullControl'),   # BUILTIN\Administrators
			@('S-1-5-18', 'FullControl'),       # NT AUTHORITY\SYSTEM
			@('S-1-5-32-545', 'ReadAndExecute') # BUILTIN\Users
		)
		foreach ($Rule in $Rules) {
			$Sid = New-Object System.Security.Principal.SecurityIdentifier($Rule[0])
			$Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($Sid, $Rule[1], $Inherit, $Propagate, 'Allow')))
		}
		$Acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))

		# Create the folder with these permissions already in place, so there is no moment
		# when it carries the permissions inherited from $ITFolder
		try {
			if ($PSVersionTable.PSEdition -eq 'Core') {
				$null = [System.IO.FileSystemAclExtensions]::CreateDirectory($Acl, $ClaudeFolder)
			} else {
				$null = [System.IO.Directory]::CreateDirectory($ClaudeFolder, $Acl)
			}
		} catch {
			Write-Verbose "Could not create the folder with permissions applied ($_). Creating it, then applying them."
			New-Item -ItemType Directory -Path $ClaudeFolder -Force -ErrorAction Stop | Out-Null
		}
		# Apply again in case the folder was recreated by someone else in the meantime
		Set-Acl -LiteralPath $ClaudeFolder -AclObject $Acl -ErrorAction Stop

		# Verify: protected, owned by Administrators or SYSTEM, no write access for anyone
		# else, and empty
		$Check = Get-Acl -LiteralPath $ClaudeFolder
		$Trusted = @('S-1-5-32-544', 'S-1-5-18')
		$WriteRights = [System.Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
		$WriteRules = @($Check.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
			($_.AccessControlType -eq 'Allow') -and ($Trusted -notcontains $_.IdentityReference.Value) -and (($_.FileSystemRights -band $WriteRights) -ne 0)
		})
		$OwnerSid = $Check.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
		$Contents = @(Get-ChildItem -LiteralPath $ClaudeFolder -Force)
		if (-not $Check.AreAccessRulesProtected -or ($Trusted -notcontains $OwnerSid) -or $WriteRules.Count -gt 0 -or $Contents.Count -gt 0) {
			throw "$ClaudeFolder does not have the expected locked-down permissions or is not empty. Remove it by hand and try again."
		}
		Write-Host " [OK] Folder permissions restricted to Administrators and SYSTEM (Users: read/run)" -ForegroundColor Green

		Copy-Item -LiteralPath $TempExe -Destination $ClaudeExe -Force -ErrorAction Stop
		Set-Content -LiteralPath $Paths.ChannelFile -Value $Channel -Encoding Ascii -ErrorAction Stop

		# Check the copy that will actually run
		$Signature = Test-ClaudeCodeSignature -Path $ClaudeExe
		if (-not $Signature.IsValid) {
			$null = Remove-DirectoryTree -Path $ClaudeFolder
			throw "Installed claude.exe failed the signature check: $($Signature.Reason)"
		}
		Write-Host " [OK] Installed to $ClaudeFolder" -ForegroundColor Green

		Write-Host "`nStep 4: Adding to system PATH..." -ForegroundColor Yellow
		if (Add-PathEntry -Path $ClaudeFolder -Scope Machine) {
			Write-Host " [OK] Added to system PATH" -ForegroundColor Green
		} else {
			Write-Host " [OK] Already in system PATH" -ForegroundColor Green
		}

		Write-Host "`nStep 5: Turning off the built-in auto-updater..." -ForegroundColor Yellow
		if (Set-ClaudeCodeAutoUpdate -State Disabled) {
			Write-Host " [OK] DISABLE_AUTOUPDATER set in $($Paths.ManagedSettingsFile)" -ForegroundColor Green
		} else {
			Write-Host " [!] Could not turn off the auto-updater. Users may get per-user copies in their profiles." -ForegroundColor Yellow
		}

		$Installed = (Get-ClaudeCodeVersionInfo -ClaudeExe $ClaudeExe -SkipLatest).Current
		Write-Host "`n=== Installation Complete ===" -ForegroundColor Green
		if ($Installed) { Write-Host "Version: $Installed ($Channel channel)" -ForegroundColor Gray }
		Write-Host "Run Start-ClaudeCode to launch." -ForegroundColor Cyan
		return $true

	} catch {
		Write-Host "[!] Installation failed: $_" -ForegroundColor Red
		return $false
	} finally {
		$ProgressPreference = $PrevProgress
		Remove-Item -LiteralPath $TempExe -Force -ErrorAction SilentlyContinue
	}
}

Function Install-ClaudeDesktopPrereqs {
	<#
	.SYNOPSIS
		Installs or updates machine-wide prerequisites for Claude Desktop add-ons (Windows-MCP, Code sessions, npx MCP servers, Cowork).
	.DESCRIPTION
		Components:
		  WindowsMcp - Python 3.13+ and uv, via Install-WindowsMcpPrereqs.
		  Git        - Git for Windows (Git.Git), which Claude Desktop needs for Code sessions that use
		               a Git worktree (and for every Code session before version 2.9939.2).
		  NodeJS     - Node.js LTS (OpenJS.NodeJS.LTS), for MCP servers configured to launch with npx.
		  Cowork     - Enables the Virtual Machine Platform feature. Needs a restart, and on RDS or VDI
		               only works if the host exposes nested virtualization.

		Everything installs machine-wide with winget --scope machine (or to Program Files for uv), so
		every RDS user gets the same tools. Safe to re-run: installed components are skipped unless
		-Update is used.

		With -Update, installed winget packages are upgraded, and uv is reinstalled only when a newer
		GitHub release exists and no uv or uvx process is running (a running Windows-MCP server locks
		uvx.exe; the next run retries).

		Supports -WhatIf. Works as an administrator or as SYSTEM (scheduled task or RMM). Run from
		64-bit Windows PowerShell 5.1.
	.PARAMETER Component
		Which prerequisites to handle. Default: WindowsMcp, Git. Add NodeJS or Cowork as needed.
	.PARAMETER Update
		Upgrade components that are already installed.
	.EXAMPLE
		Install-ClaudeDesktopPrereqs
	.EXAMPLE
		Install-ClaudeDesktopPrereqs -Component WindowsMcp, Git, NodeJS -Verbose
	.EXAMPLE
		Install-ClaudeDesktopPrereqs -Update -WhatIf
	.NOTES
		Sources: https://github.com/CursorTouch/Windows-MCP (Python 3.13+, uv)
		         https://claude.com/docs/government/deploy-desktop/windows-checklist (Git for Code, Virtual Machine Platform for Cowork)
	.OUTPUTS
		System.Boolean. $true when every requested component succeeded.
	#>
	[CmdletBinding(SupportsShouldProcess)]
	[OutputType([bool])]
	param(
		[ValidateSet('WindowsMcp', 'Git', 'NodeJS', 'Cowork')]
		[string[]]$Component = @('WindowsMcp', 'Git'),

		[switch]$Update
	)

	function Invoke-ClaudeWinGet {
		[CmdletBinding(SupportsShouldProcess)]
		param([string]$WinGet, [string]$Id, [string]$TestPath, [switch]$Upgrade)
		$Installed = Test-Path -LiteralPath $TestPath
		if ($Installed -and -not $Upgrade) {
			Write-Host "$Id already installed." -ForegroundColor Green
			return $true
		}
		if ($Installed) {
			if (-not $PSCmdlet.ShouldProcess($Id, 'winget upgrade')) { return $true }
			Write-Host "Checking $Id for updates..." -ForegroundColor Cyan
			& $WinGet upgrade --id $Id --exact --source winget --silent --accept-package-agreements --accept-source-agreements --disable-interactivity | Out-Host
		} else {
			if (-not $PSCmdlet.ShouldProcess($Id, 'winget install (scope machine)')) { return $true }
			Write-Host "Installing $Id for all users..." -ForegroundColor Cyan
			& $WinGet install --id $Id --exact --source winget --scope machine --silent --accept-package-agreements --accept-source-agreements --disable-interactivity | Out-Host
		}
		# -1978335189 (0x8A15002B) = no applicable update, -1978335135 (0x8A150061) = already installed
		if ($LASTEXITCODE -notin 0, -1978335189, -1978335135) {
			Write-Host "winget exited with code $LASTEXITCODE for $Id." -ForegroundColor Red
			return $false
		}
		if (-not (Test-Path -LiteralPath $TestPath)) {
			Write-Host "$Id did not install to the expected path ($TestPath)." -ForegroundColor Red
			return $false
		}
		Write-Verbose "$Id OK at $TestPath"
		return $true
	}

	if (-not (Test-IsAdmin)) {
		Write-Host "Install-ClaudeDesktopPrereqs must be run as Administrator." -ForegroundColor Red
		return $false
	}
	if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
		Write-Host "Run this from 64-bit PowerShell ($env:SystemRoot\sysnative\WindowsPowerShell\v1.0\powershell.exe)." -ForegroundColor Red
		return $false
	}
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
	$AllOk = $true

	#region WindowsMcp (Python + uv)
	if ($Component -contains 'WindowsMcp') {
		try {
			$UvExe = Join-Path $env:ProgramFiles 'uv\uv.exe'
			$ForceUv = $false
			if ($Update -and (Test-Path -LiteralPath $UvExe)) {
				$Installed = $null
				if ((& $UvExe --version) -match '(\d+\.\d+\.\d+)') { $Installed = [version]$Matches[1] }
				$Response = [System.Net.WebRequest]::Create('https://github.com/astral-sh/uv/releases/latest').GetResponse()
				try { $LatestTag = $Response.ResponseUri.Segments[-1] } finally { $Response.Dispose() }
				$Latest = $null
				if (-not [version]::TryParse($LatestTag, [ref]$Latest)) { throw "Unexpected uv release tag: $LatestTag" }
				Write-Verbose "uv installed $Installed, latest $Latest"
				if ($Installed -and $Latest -gt $Installed) {
					if (Get-Process -Name uv, uvx -ErrorAction SilentlyContinue) {
						Write-Host "uv $Latest is available, but uv/uvx is running (likely Windows-MCP in a user session). Skipping until next run." -ForegroundColor Yellow
					} else {
						$ForceUv = $true
					}
				}
			}
			$Result = Install-WindowsMcpPrereqs -Force:$ForceUv -ErrorAction Stop
			Write-Verbose ("Python: {0}  uv: {1}" -f $Result.Python, $Result.Uv)
			if ($Update -and $Result.PythonPath) {
				$WinGet = Get-WinGetPath
				if ($WinGet) {
					# Picks up Python 3.13.x patch releases
					if (-not (Invoke-ClaudeWinGet -WinGet $WinGet -Id 'Python.Python.3.13' -TestPath $Result.PythonPath -Upgrade)) { $AllOk = $false }
				}
			}
		} catch {
			Write-Host "Windows-MCP prerequisites failed: $($_.Exception.Message)" -ForegroundColor Red
			$AllOk = $false
		}
	}
	#endregion

	#region Git and Node.js via winget
	$WinGetTargets = @()
	if ($Component -contains 'Git') { $WinGetTargets += @{ Id = 'Git.Git'; Path = "$env:ProgramFiles\Git\cmd\git.exe" } }
	if ($Component -contains 'NodeJS') { $WinGetTargets += @{ Id = 'OpenJS.NodeJS.LTS'; Path = "$env:ProgramFiles\nodejs\node.exe" } }
	if ($WinGetTargets) {
		$WinGet = Get-WinGetPath
		if (-not $WinGet) {
			Write-Host "winget is not available. Run Install-WinGet as a logged-on administrator first." -ForegroundColor Red
			$AllOk = $false
		} else {
			foreach ($Target in $WinGetTargets) {
				if (-not (Invoke-ClaudeWinGet -WinGet $WinGet -Id $Target.Id -TestPath $Target.Path -Upgrade:$Update)) { $AllOk = $false }
			}
		}
	}
	#endregion

	#region Cowork (Virtual Machine Platform)
	if ($Component -contains 'Cowork') {
		$Feature = Get-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -ErrorAction SilentlyContinue
		if (-not $Feature) {
			Write-Host "Virtual Machine Platform is not available on this OS, so Cowork cannot run here." -ForegroundColor Yellow
		} elseif ($Feature.State -eq 'Enabled') {
			Write-Host "Virtual Machine Platform already enabled." -ForegroundColor Green
		} elseif ($PSCmdlet.ShouldProcess('VirtualMachinePlatform', 'Enable Windows optional feature')) {
			try {
				$Enable = Enable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -All -NoRestart -ErrorAction Stop
				Write-Host "Virtual Machine Platform enabled." -ForegroundColor Green
				if ($Enable.RestartNeeded) { Write-Host "A restart is required before Cowork can use it. Schedule one; this function does not restart." -ForegroundColor Yellow }
			} catch {
				Write-Host "Could not enable Virtual Machine Platform: $($_.Exception.Message)" -ForegroundColor Red
				$AllOk = $false
			}
		}
	}
	#endregion

	return $AllOk
}

Function Install-NetExtender {
	$App = Get-WmiObject -Class Win32_Product | Where-Object -Property "Name" -Like "*NetExtender*"

	If ($App) {
		$Name = $App.Name
		Write-Host "$Name is already installed. Please uninstall and reboot before attempting a fresh install."
	} Else {
		Write-Host "Downloading & Installing NetExtender"
		If (Get-Command winget -ErrorAction SilentlyContinue) {
			winget source update
			Invoke-WinGetInstall -Id SonicWall.NetExtender
		} Else {
			If (!(Get-Command choco -ErrorAction SilentlyContinue)) {Install-Choco}
			Choco upgrade sonicwall-sslvpn-netextender -y
		}
	}
}

Function Install-NiniteApps {
	If (-not (Test-Path '$ITFolder\NinitePro.exe')) {Install-NinitePro}
	Write-Host "Install Ninite Apps, waiting for install to complete and logging the results."
		$NiniteCache = "\\adsaltoxl\data\Software\Ninite\NiniteDownloads"
		If(test-path $NiniteCache){
			& $ITFolder\NinitePro.exe /select 7-Zip Air Chrome 'Firefox ESR' Zoom Greenshot 'Notepad++' 'Paint.NET' Reader VLC /cachepath $NiniteCache /allusers /silent '$ITFolder\NiniteReport.txt' | Wait-Process
		} ELSE {
			& $ITFolder\NinitePro.exe /select 7-Zip Air Chrome 'Firefox ESR' Zoom Greenshot 'Notepad++' 'Paint.NET' Reader VLC /nocache /allusers /silent '$ITFolder\NiniteReport.txt' | Wait-Process
		}
	Get-Content '$ITFolder\NiniteReport.txt'
	Write-Host "End of Install Ninite Apps"
}

Function Install-NinitePro {
	Write-Host "Downloading Ninite Installer"
	New-Item -ItemType Directory -Force -Path $ITFolder
	(New-Object System.Net.WebClient).DownloadFile('https://files.mauletech.com/Software/NinitePro.exe?dl', '$ITFolder\NinitePro.exe')
	Write-Host "Schedule Ninite Updates"
	$Trigger = New-ScheduledTaskTrigger -AtStartup
	$User = "NT AUTHORITY\SYSTEM"
	$Action = New-ScheduledTaskAction -Execute "$ITFolder\NinitePro.exe" -Argument "/updateonly /nocache /silent $ITFolder\NiniteUpdates.log"
	Register-ScheduledTask -TaskName "Update Apps" -Trigger $Trigger -User $User -Action $Action -RunLevel Highest -Force
	Write-Host "End of Schedule Ninite Updates"
}

Function Install-O2016STD([String] $MSPURL){
	Write-Host "Downloading MS Office"
		Enable-SSL
		New-Item -ItemType Directory -Force -Path '$ITFolder\O2016STD'
		(New-Object System.Net.WebClient).DownloadFile('https://files.mauletech.com/Software/O2016_STD_X64.exe?dl', '$ITFolder\O2016STD\O2016_STD_X64.exe')

	Write-Host "Downloading MS Office config files"
		$MSPfilename = $MSPURL.Substring($MSPURL.LastIndexOf("/") + 1)
		$MSPfilepath = '$ITFolder\O2016STD\' + $MSPfilename
		(New-Object System.Net.WebClient).DownloadFile($MSPURL, $MSPfilepath)

	Write-Host "Installing Office"
		& '$ITFolder\O2016STD\O2016_STD_X64.exe' -pth!nSong70 -o$ITFolder\O2016STD -y | Wait-Process
		& '$ITFolder\O2016STD\setup.exe' /adminfile $MSPfilepath | Wait-Process

	Write-Host "Placing Shortcuts"
		$TargetFile = 'C:\Program Files\Microsoft Office\Office16\OUTLOOK.EXE'
		$ShortcutFile = "$env:Public\Desktop\Outlook.lnk"
		$WScriptShell = New-Object -ComObject WScript.Shell
		$Shortcut = $WScriptShell.CreateShortcut($ShortcutFile)
		$Shortcut.TargetPath = $TargetFile
		$Shortcut.Save()

		$TargetFile = 'C:\Program Files\Microsoft Office\Office16\EXCEL.EXE'
		$ShortcutFile = "$env:Public\Desktop\Excel.lnk"
		$WScriptShell = New-Object -ComObject WScript.Shell
		$Shortcut = $WScriptShell.CreateShortcut($ShortcutFile)
		$Shortcut.TargetPath = $TargetFile
		$Shortcut.Save()

		$TargetFile = 'C:\Program Files\Microsoft Office\Office16\WINWORD.EXE'
		$ShortcutFile = "$env:Public\Desktop\Word.lnk"
		$WScriptShell = New-Object -ComObject WScript.Shell
		$Shortcut = $WScriptShell.CreateShortcut($ShortcutFile)
		$Shortcut.TargetPath = $TargetFile
		$Shortcut.Save()
}

Function Install-O365 {
	[CmdletBinding()]
	param(
		[String]$SiteCode = "Generic",
		[String]$ConfigUrl,
		[Switch]$SharedComputer
	)
	
	Write-Host "Downloading MS Office"
	Enable-SSL
	
	function Get-ODTUri {
		<#
		.SYNOPSIS
		Get Download URL of latest Office 365 Deployment Tool (ODT)
		#>
		[CmdletBinding()]
		[OutputType([string])]
		param ()
		
		$url = "https://www.microsoft.com/en-us/download/details.aspx?id=49117"
		
		try {
			$response = Invoke-WebRequest -Uri $url -UseBasicParsing -ErrorAction Stop
		}
		catch {
			throw "Failed to connect to ODT: $url with error $_."
		}
		
		$ODTUri = $response.Links | Where-Object { 
			$_.href -match "https://download\.microsoft\.com/download/.*/officedeploymenttool_.*\.exe" 
		}
		
		if ($ODTUri) {
			return $ODTUri.href
		}
		else {
			throw "Could not find ODT download link on the page"
		}
	}

	# Get the ODT Setup.exe URL
	$downloadUrl = Get-ODTUri
	Write-Host "ODT Download URL: $downloadUrl"

	# Create the M365 folder if it doesn't exist
	$m365Folder = Join-Path $ITFolder "M365"
	if (-not (Test-Path $m365Folder)) {
		New-Item -Path $m365Folder -ItemType Directory -Force | Out-Null
		Write-Host "Created folder: $m365Folder"
	}

	# Download using your existing function
	$odtPath = Join-Path $m365Folder "ODTSetup.exe"
	Invoke-RestMethod -Uri $downloadUrl -OutFile $(Join-Path -Path $m365Folder -ChildPath ODTSetup.exe)

	# Extract silently to the same folder
	Write-Host "Extracting ODT to: $m365Folder"
	Start-Process -FilePath $odtPath -ArgumentList "/quiet /extract:`"$m365Folder`"" -Wait

	Write-Host "ODT extracted successfully to $m365Folder"

	# Determine config file source and destination
	Write-Host "Downloading MS Office config files"
	if ($ConfigUrl) {
		# Use the provided URL directly
		$O365ConfigSource = $ConfigUrl
		$configFileName = Split-Path $ConfigUrl -Leaf
		if (-not $configFileName.EndsWith('.xml')) {
			$configFileName = "O365_Config.xml"
		}
		$O365ConfigDest = Join-Path "$ITFolder\O365" $configFileName
	}
	else {
		# Build URL from SiteCode
		$O365ConfigSource = "https://raw.githubusercontent.com/MauleTech/BinCache/refs/heads/main/Utilities/M365/${SiteCode}_O365_Config.xml"
		$O365ConfigDest = "$m365Folder\${SiteCode}_O365_Config.xml"
	}
	
	# Ensure O365 folder exists
	if (-not (Test-Path $m365Folder)) {
		New-Item -Path $m365Folder -ItemType Directory -Force | Out-Null
	}
	
	(New-Object System.Net.WebClient).DownloadFile($O365ConfigSource, $O365ConfigDest)
	
	# Modify config for SharedComputer if switch is enabled
	if ($SharedComputer) {
		Write-Host "Enabling SharedComputerLicensing in config file"
		[xml]$configXml = Get-Content $O365ConfigDest
		
		# Find and update SharedComputerLicensing property
		$sharedComputerProperty = $configXml.SelectNodes("//Property[@Name='SharedComputerLicensing']")
		foreach ($property in $sharedComputerProperty) {
			$property.Value = "1"
		}
		
		# Save the modified config
		$configXml.Save($O365ConfigDest)
		Write-Host "SharedComputerLicensing enabled"
	}
	
	Write-Host "Installing Office"
	& $m365Folder\setup.exe /configure $O365ConfigDest | Wait-Process
	
	Write-Host "Placing Shortcuts"
	
	# Outlook shortcut
	If (Test-Path "C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE") {
		$TargetFile = "C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"
	} 
	ELSEIF (Test-Path "C:\Program Files (x86)\Microsoft Office\root\Office16\OUTLOOK.EXE") {
		$TargetFile = "C:\Program Files (x86)\Microsoft Office\root\Office16\OUTLOOK.EXE"
	}
	if ($TargetFile) {
		$ShortcutFile = "$env:Public\Desktop\Outlook.lnk"
		$WScriptShell = New-Object -ComObject WScript.Shell
		$Shortcut = $WScriptShell.CreateShortcut($ShortcutFile)
		$Shortcut.TargetPath = $TargetFile
		$Shortcut.Save()
	}

	# Excel shortcut
	$TargetFile = $null
	If (Test-Path "C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE") {
		$TargetFile = "C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE"
	} 
	ELSEIF (Test-Path "C:\Program Files (x86)\Microsoft Office\root\Office16\EXCEL.EXE") {
		$TargetFile = "C:\Program Files (x86)\Microsoft Office\root\Office16\EXCEL.EXE"
	}
	if ($TargetFile) {
		$ShortcutFile = "$env:Public\Desktop\Excel.lnk"
		$WScriptShell = New-Object -ComObject WScript.Shell
		$Shortcut = $WScriptShell.CreateShortcut($ShortcutFile)
		$Shortcut.TargetPath = $TargetFile
		$Shortcut.Save()
	}

	# Word shortcut
	$TargetFile = $null
	If (Test-Path "C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE") {
		$TargetFile = "C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
	} 
	ELSEIF (Test-Path "C:\Program Files (x86)\Microsoft Office\root\Office16\WINWORD.EXE") {
		$TargetFile = "C:\Program Files (x86)\Microsoft Office\root\Office16\WINWORD.EXE"
	}
	if ($TargetFile) {
		$ShortcutFile = "$env:Public\Desktop\Word.lnk"
		$WScriptShell = New-Object -ComObject WScript.Shell
		$Shortcut = $WScriptShell.CreateShortcut($ShortcutFile)
		$Shortcut.TargetPath = $TargetFile
		$Shortcut.Save()
	}
}

Function Install-O365ProofPointConnectors {
<#
	.SYNOPSIS
		Installs the proofpoint inbound and outbound connectors in exchange online, as well as spam bypass for emails coming from exchange.
#>
	If (Get-Command Get-Mailbox -ErrorAction SilentlyContinue){
		Function Install-ProofPointInbound {
			New-InboundConnector -Name "Inbound from ProofPoint" -Comment "Only accept email from ProofPoint transport addresses" -Enabled $True  -SenderDomains * -RestrictDomainsToIPAddresses $true -RequireTls $true -SenderIPAddresses 148.163.159.0/24, 148.163.158.0/24, 148.163.157.0/24, 148.163.156.0/24, 148.163.155.0/24, 148.163.154.0/24, 148.163.153.0/24, 148.163.151.0/24, 148.163.150.0/24, 148.163.149.0/24, 148.163.148.0/24, 148.163.147.0/24, 148.163.146.0/24, 148.163.145.0/24, 148.163.143.0/24, 148.163.142.0/24, 148.163.141.0/24, 148.163.140.0/24, 148.163.139.0/24, 148.163.138.0/24, 148.163.137.0/24, 148.163.135.0/24, 148.163.134.0/24, 148.163.133.0/24, 148.163.132.0/24, 148.163.131.0/24, 148.163.130.0/24, 148.163.129.0/24, 52.54.85.198, 52.55.243.18, 34.192.199.2, 67.231.156.0/24, 67.231.155.0/24, 67.231.154.0/24, 67.231.153.0/24, 67.231.152.0/24, 67.231.148.0/24, 67.231.147.0/24, 67.231.146.0/24, 67.231.145.0/24, 67.231.144.0/24, 148.163.152.0/24, 148.163.144.0/24, 148.163.136.0/24, 148.163.128.0/24, 67.231.149.0/24
		}

		Function Install-ProofPointOutbound {
			New-OutboundConnector -Name "Outbound to ProofPoint" -Comment "Send all external outbound email through ProofPoint SmartHost" -Enabled $true -RecipientDomains * -SmartHosts outbound-us1.ppe-hosted.com -TlsSettings EncryptionOnly -UseMXRecord $false
		}

		If (Get-InboundConnector) {
			$Readhost = Read-Host "Warning, an inbound connector already exists.`nAre you sure you want to install the ProofPoint connector which may conflict?`n( y / n ) "
			Switch ($ReadHost)
			{
				Y { Write-Host "Installing the Proofpoint Inbound Connector.";Install-ProofPointInbound }
				N { break }
				Default { "You didn't enter the a correct response" }
			}
		} else {
			Write-Host "Installing the Proofpoint Inbound Connector."
			Install-ProofPointInbound
		}

		If (Get-OutboundConnector) {
			$Readhost = Read-Host "Warning, an outbound connector already exists.`nAre you sure you want to install the ProofPoint connector which may conflict? ( y / n ) "
			Switch ($ReadHost)
			{
				Y { Write-Host "Installing the Proofpoint Outbound Connector.";Install-ProofPointOutbound }
				N { break }
				Default { "You didn't enter the a correct response" }
			}
		} Else {
			Write-Host "Installing the Proofpoint Outbound Connector."
			Install-ProofPointOutbound
		}

		Set-HostedConnectionFilterPolicy "Default" -IPAllowList 148.163.147.0/24, 148.163.146.0/24, 148.163.145.0/24, 148.163.143.0/24, 148.163.142.0/24, 148.163.141.0/24, 148.163.140.0/24, 148.163.139.0/24, 148.163.138.0/24, 148.163.137.0/24, 148.163.135.0/24, 148.163.134.0/24, 148.163.133.0/24, 148.163.132.0/24, 148.163.131.0/24, 148.163.130.0/24, 148.163.129.0/24, 52.54.85.198, 52.55.243.18, 34.192.199.2, 67.231.156.0/24, 67.231.155.0/24, 67.231.154.0/24, 67.231.153.0/24, 67.231.152.0/24, 67.231.148.0/24, 67.231.147.0/24, 67.231.146.0/24, 67.231.145.0/24, 67.231.144.0/24, 148.163.152.0/24, 148.163.144.0/24, 148.163.136.0/24, 148.163.128.0/24, 67.231.149.0/24 -EnableSafeList $True -AdminDisplayName "Proofpoint Bypass 365 Spam filter"
		Set-HostedContentFilterPolicy -Identity "Default" -AddXHeaderValue "Office 365 Notice: Possible Spam" -AdminDisplayName "Disabled 365 Filtering, inbound handled by Proofpoint." -BulkSpamAction "NoAction" -BulkThreshold 9 -DownloadLink $False -EnableEndUserSpamNotifications $False -EnableLanguageBlockList $False -EnableRegionBlockList $False -HighConfidencePhishAction Quarantine -HighConfidenceSpamAction AddXHeader -IncreaseScoreWithBizOrInfoUrls Off -IncreaseScoreWithImageLinks Off -IncreaseScoreWithNumericIps Off -IncreaseScoreWithRedirectToOtherPort Off -InlineSafetyTipsEnabled $False -MakeDefault -MarkAsSpamBulkMail Off -MarkAsSpamEmbedTagsInHtml Off -MarkAsSpamEmptyMessages Off -MarkAsSpamFormTagsInHtml Off -MarkAsSpamFramesInHtml Off -MarkAsSpamFromAddressAuthFail Off -MarkAsSpamJavaScriptInHtml Off -MarkAsSpamNdrBackscatter Off -MarkAsSpamObjectTagsInHtml Off -MarkAsSpamSensitiveWordList Off -MarkAsSpamSpfRecordHardFail Off -MarkAsSpamWebBugsInHtml Off -PhishSpamAction AddXHeader -PhishZapEnabled $False -QuarantineRetentionPeriod 30 -RedirectToRecipients $Null -RegionBlockList $Null -SpamAction AddXHeader -SpamZapEnabled $False -TestModeAction None -TestModeBccToRecipients $Null
		$DisableMailoxJunkFilters = Get-ExoMailbox -RecipientTypeDetails UserMailbox -ResultSize Unlimited; $All | foreach {Set-MailboxJunkEmailConfiguration $_.Name -Enabled $false}
	} Else {
		Write-Host "You are not connected to an exchange server. Try the command 'Connect-O365Exchange'."
	}
}

Function Install-ScreenConnect {
	<#
	.Synopsis
		Installs the ScreenConnect Remote Support Software
	.Description
		Installs ScreenConnect Remote Support Software from MauleTech BinCache
		on machines that do not have the MauleTech instance yet.
		To upgrade or repair an existing client, use Update-ScreenConnect. It is safe to push from the
		ScreenConnect server and keeps the machine's custom properties.
	.Parameter Force
		If the MauleTech instance is already present, hands off to Update-ScreenConnect -Force, which
		upgrades an older client or repairs a current one. Downgrades are refused.
		Other ScreenConnect instances on the machine are ignored when deciding whether to install.
	.EXAMPLE
		Install-ScreenConnect
		Installs the MauleTech ScreenConnect client if it is not already installed.
	.EXAMPLE
		Install-ScreenConnect -Force
		Same as Update-ScreenConnect -Force when the client is already installed: upgrades or repairs it.
		Check the result in C:\IT\Logs\ScreenConnect-Install.status.
	.NOTES
		Downloads and installs the ScreenConnect client from:
		https://github.com/MauleTech/BinCache/raw/refs/heads/main/ScreenConnect.ClientSetup%20(MauleTech).msi
		When the BinCache MSI is updated, update $InstallHash here and in Update-ScreenConnect (PS-Update.psm1).
	#>
	[cmdletbinding()]
	param(
		[switch]$Force
	)

	if (-not $Global:ITFolder) { $Global:ITFolder = "$env:SystemDrive\IT" }

	# Only the MauleTech instance counts; other ScreenConnect instances may be installed on the machine
	$InstanceId = 'f07df9e5f6734da4'
	$ServiceName = "ScreenConnect Client ($InstanceId)"
	$ExistingService = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
	Write-Verbose "Looking for service '$ServiceName'. Found: $([bool]$ExistingService)"
	If ($Force -or -not $ExistingService) {
		If ($Force -and $ExistingService) {
			# An inline msiexec from a pushed ScreenConnect command deadlocks the client service, so upgrades go through Update-ScreenConnect
			Write-Host "Force flag specified. Handing off to Update-ScreenConnect -Force." -ForegroundColor Yellow
			Update-ScreenConnect -Force
			return
		}
		Write-Host "Installing ScreenConnect Remote Support Software." -ForegroundColor Green

		# Direct URL to the ScreenConnect MSI
		$InstallURL = 'https://github.com/MauleTech/BinCache/raw/refs/heads/main/ScreenConnect.ClientSetup%20(MauleTech).msi'
		$InstallHash = 'E4B9B332772BE2799EF131A655F7BED59E8C708D3895D096CEF06548529E882D'

		Try {
			# Download the installer using Get-FileDownload from MauleTech/PWSH
			$ScreenConnectInstaller = Get-FileDownload -URL $InstallURL -SaveToFolder "$ITFolder\ScreenConnect" -Checksum $InstallHash
			$msiPath = $ScreenConnectInstaller[1]

			# Install the MSI silently
			Write-Host "Installing ScreenConnect from: $msiPath" -ForegroundColor Cyan
			$arguments = "/i `"$msiPath`" /quiet /norestart"
			$process = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru

			# Check installation result
			if ($process.ExitCode -eq 0) {
				Write-Host "Installation of ScreenConnect completed successfully." -ForegroundColor Green
			} else {
				Write-Host "Installation failed with exit code: $($process.ExitCode)" -ForegroundColor Red
			}
		} Catch {
			Write-Host "Error during ScreenConnect installation: $_" -ForegroundColor Red
		}
	} Else {
		Write-Host "ScreenConnect service '$ServiceName' is already installed." -ForegroundColor Green
	}
}

Function Install-SophosConnect {
	<#
	.SYNOPSIS
		Installs the Sophos Connect VPN Client
	.DESCRIPTION
		Downloads and installs Sophos Connect SSL VPN client using Get-FileDownload.
		Uses a default download URL that can be overridden with the -DownloadURL parameter.
	.PARAMETER DownloadURL
		(Optional) Direct URL to the Sophos Connect MSI installer. If not provided, uses the
		default URL for version 2.5.0.
	.EXAMPLE
		Install-SophosConnect
		Downloads and installs Sophos Connect using the default URL.
	.EXAMPLE
		Install-SophosConnect -DownloadURL "https://yourfirewall.com/downloads/SophosConnect_2.5_(IPsec_and_SSLVPN).msi"
		Downloads and installs from a specific URL (useful for organization-specific versions).
	.NOTES
		Sophos Connect is typically downloaded from:
		- https://www.sophos.com/en-us/support/downloads/utm-downloads (public downloads)
		- Your organization's Sophos Firewall VPN portal (https://yourfirewall/userportal)
		The installer is usually named: SophosConnect_x.x_GA_IPsec_and_SSLVPN.msi
	#>
	[cmdletbinding()]
	param(
		[Parameter(Mandatory = $false)]
		[string]$DownloadURL = "https://files.mauletech.com/files/Utilities/SophosConnect_2.5.0_GA(IPsec_and_SSLVPN).msi?dl"
	)

	# Check if Sophos Connect is already installed
	$App = Get-WmiObject -Class Win32_Product | Where-Object -Property "Name" -Like "*Sophos Connect*"
	$Service = Get-Service -Name "Sophos Connect Service" -ErrorAction SilentlyContinue

	If ($App -or $Service) {
		$Name = if ($App) { $App.Name } else { "Sophos Connect" }
		Write-Host "$Name is already installed." -ForegroundColor Green
		$Version = if ($App) { $App.Version } else { "Unknown" }
		Write-Host "Installed version: $Version"
		Write-Host "To upgrade, uninstall the current version first and reboot before installing a new version."
	}
	Else {
		Write-Host "Installing Sophos Connect VPN Client" -ForegroundColor Cyan
		Write-Host "Using download URL: $DownloadURL" -ForegroundColor Cyan

		# Download and install
		Try {
			Write-Host "Downloading Sophos Connect from: $DownloadURL" -ForegroundColor Cyan
			$SophosInstaller = Get-FileDownload -URL $DownloadURL -SaveToFolder "$ITFolder\SophosConnect"
			$msiPath = $SophosInstaller[1]

			If (Test-Path $msiPath) {
				Write-Host "Installing Sophos Connect..." -ForegroundColor Cyan
				$arguments = "/i `"$msiPath`" /quiet /norestart"
				$process = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru

				if ($process.ExitCode -eq 0) {
					Write-Host "Installation of Sophos Connect completed successfully." -ForegroundColor Green
					Write-Host "You can now use Connect-SophosConnect to establish VPN connections."
				}
				else {
					Write-Host "Installation failed with exit code: $($process.ExitCode)" -ForegroundColor Red
					Write-Host "Common exit codes:" -ForegroundColor Yellow
					Write-Host "  1603 - Fatal error during installation" -ForegroundColor Gray
					Write-Host "  1618 - Another installation is already in progress" -ForegroundColor Gray
					Write-Host "  1619 - Installation package could not be opened" -ForegroundColor Gray
				}
			}
			Else {
				Write-Host "Download failed. File not found at: $msiPath" -ForegroundColor Red
			}
		}
		Catch {
			Write-Host "Error during installation: $_" -ForegroundColor Red
			Write-Host "You can try:" -ForegroundColor Yellow
			Write-Host "  1. Specify a different URL with -DownloadURL parameter" -ForegroundColor Gray
			Write-Host "  2. Check your network connection and try again" -ForegroundColor Gray
		}
	}
}

Function Install-SophosDnsCert {
    <#
    .SYNOPSIS
    Installs the Sophos root and SSL inspection CA certificates.
    .DESCRIPTION
    Installs the Sophos Internet Protection Root CA and the Sophos firewall SSL inspection
    CA certificates (PHX and ABQ data centers) from OneOffs\Sophos_certificate.pem into the
    LocalMachine Root store. Only missing certificates are installed unless -Force is used.
    Also enables the Windows trust store in Firefox when Firefox is installed.
    .PARAMETER Force
    Reinstall all certificates in the PEM bundle even if they are already present.
    .EXAMPLE
    Install-SophosDnsCert
    .EXAMPLE
    Install-SophosDnsCert -Force
    #>
    [CmdletBinding()]
    param(
        [switch]$Force
    )

    Write-Host "Checking Root Certificates"
    $expectedThumbprints = @(
        "F415AEF803CE13AF11AD14FE5D38F9CF2D91C6CD" # Sophos Internet Protection Root CA, expires 2044
        "BCDD30059715B32E64B79DBC37688C60CEF4F965" # PHX DataCenter SSL CA (CA_yxwlRPvOh3TSWki), expires 2036
        "80521857332C512366DBD96B910ADA93E9A42DC6" # ABQ DataCenter SSL CA (CA_pQmJJzMk8nRoDQm), expires 2036
		# Add more thumbprints here as needed
    )

    $missingCerts = $expectedThumbprints | Where-Object {
        !(Test-Path "Cert:\LocalMachine\Root\$_" -ea SilentlyContinue)
    }

    If (!$Force -and $missingCerts.Count -eq 0) {
        Write-Host -ForegroundColor Green "All Sophos Root Certs are already installed. Use -Force to reinstall."
        return
    }

    If ($Force) {
        Write-Host "Force mode: will attempt to install all certificates."
    } else {
        Write-Host "$($missingCerts.Count) certificate(s) missing. Proceeding with install."
    }

    $certFilePath = "$Env:SystemDrive\IT\GitHub\PWSH\OneOffs\Sophos_certificate.pem"
    If (!(Test-Path $certFilePath -ea SilentlyContinue)) {
        Write-Host "Downloading the Sophos Root Cert"
        irm 'https://raw.githubusercontent.com/MauleTech/PWSH/refs/heads/main/LoadFunctions.txt' | iex
        Update-ITFunctions
    }

    Write-Host "Installing Sophos Root Certs"
    $pemContent = Get-Content -Path $certFilePath -Raw
    $certMatches = [regex]::Matches($pemContent, '(?s)-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----')

    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
    $store.Open('ReadWrite')
    try {
        foreach ($match in $certMatches) {
            $certBytes = [Convert]::FromBase64String($match.Groups[1].Value.Trim())
            $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certBytes)
            if ($Force -or $cert.Thumbprint -in $missingCerts) {
                Write-Host "Installing: $($cert.Subject) [$($cert.Thumbprint)]"
                $store.Add($cert)
            } else {
                Write-Host "Skipping (already installed): $($cert.Subject)"
            }
        }
    } finally {
        $store.Close()
    }

    If (Test-Path "C:\Program Files\Mozilla Firefox\defaults\pref\") {
        Write-Host "Configuring Firefox to use the Cert"
        Set-Content "C:\Program Files\Mozilla Firefox\defaults\pref\firefox-windows-truststore.js" "pref('security.enterprise_roots.enabled', true);"
    }
}

Function Install-SophosEndpoint {
	<#
	.Synopsis
	Installs the Sophos Endpoint Software
	.Description
	Installs Sophos Endpoint Software. Requires a password to decrypt the site configuration.
	.Parameter Code
	The site code identifying which organization's Sophos configuration to use
	.Parameter Password
	The password to decrypt the Sophos site configuration file
	.Notes
	Use Protect-ConfigFile to encrypt an updated Sophos.csv before uploading to BinCache.
	#>

	###Require -RunAsAdministrator
	[cmdletbinding()]
	param(
		[string]$Code,
		[string]$Password
	)

	If (-not (Get-Service -Name "Sophos Endpoint Defense Service" -ErrorAction SilentlyContinue)) {
		Write-Host "Installing Sophos Endpoint."

		if ([string]::IsNullOrEmpty($Password)) {
			Write-Warning "No -Password provided. Check the credential store for 'Powershell Client Install Password' and pass it with -Password."
			return
		}

		# Download and decrypt the encrypted site configuration
		try {
			$DecryptedCsv = Get-DecryptedConfig -Url "https://raw.githubusercontent.com/MauleTech/BinCache/refs/heads/main/Utilities/Sophos.enc" -Password $Password
		} catch {
			Write-Error "Failed to download or decrypt site configuration: $_"
			return
		}

		$SiteConfigs = $DecryptedCsv | ConvertFrom-Csv -Delimiter ','

		# If a global variable 'SiteCode' exists, use it
		If (Get-Variable -Name SiteCode -ErrorAction SilentlyContinue) {
		$Code = $SiteCode
		$Silent = $True
	}

	if ([String]::IsNullOrEmpty(($SiteConfigs | Where-Object { $_.Code -eq $Code }).GUID)) {
	# Always display the available site codes before prompting
	Write-Host "`nAvailable Site Codes:" -ForegroundColor Cyan
	$SiteConfigs | Where-Object -Property GUID -ne "" | Select-Object Code, Site | Format-Table -AutoSize

	# Ensure $Code is provided and valid
	while ($null -eq $Code -or -not ($SiteConfigs | Where-Object { $_.Code -eq $Code })) {
		if ($null -ne $Code) {
		Write-Host "Invalid site code: $Code. Please enter a valid site code." -ForegroundColor Red
		}
			$Code = Read-Host "Enter Site Code"
		}
	}

	# Proceed with installation after validation
	$ExeUrl = 'https://'
	$GUID = ($SiteConfigs | Where-Object { $_.Code -eq $Code }).GUID
	$InstallURL = $ExeUrl + $GUID + "/SophosSetup.exe"
	$SophosInstaller = Get-FileDownload -URL $InstallURL -SaveToFolder $ITFolder\SophosEndpoint
	$ExePath = $SophosInstaller[1]
	$arguments = "--quiet"
	Write-Host "Beginning Install"
	$process = Start-Process -FilePath $ExePath -ArgumentList $arguments -Wait -PassThru

	if ($process.ExitCode -eq 0) {
		Write-Output "Installation of $ExePath completed successfully."
	} else {
		Write-Output "Installation failed with exit code: $($process.ExitCode)"
	}
	} Else {
		Write-Output "Sophos service is already installed."
	}
}

Function Install-SSLInspectionCert {
	param(
		[Parameter(Mandatory=$false)]
		[string]$TestUrl = "https://dl.google.com",

		[Parameter(Mandatory=$false)]
		[switch]$Force
	)

	# Require elevation
	If (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
		Write-Warning "This function must be run as Administrator to install certificates."
		Return
	}

	# Validate URL
	Try {
		$uri = [System.Uri]$TestUrl
	} Catch {
		Write-Warning "Invalid URL: $TestUrl"
		Return
	}
	If ($uri.Scheme -ne 'https') {
		Write-Warning "TestUrl must use the https scheme. Got: $($uri.Scheme)"
		Return
	}
	$hostname = $uri.Host
	$port = $uri.Port

	Write-Host "Connecting to ${hostname}:${port} to inspect the SSL certificate chain..."

	$tcpClient = $null
	$sslStream = $null
	$serverCert = $null
	$certChain = $null
	$interceptCert = $null
	$interceptThumbprint = $null
	$untrustedIntermediates = @()

	Try {
		$tcpClient = New-Object System.Net.Sockets.TcpClient
		$connectTask = $tcpClient.ConnectAsync($hostname, $port)
		If (-not $connectTask.Wait(10000)) {
			Throw "Connection to ${hostname}:${port} timed out after 10 seconds."
		}
		If ($connectTask.IsFaulted) {
			Throw $connectTask.Exception.InnerException
		}

		# Accept all certs during the handshake so we can inspect them
		$callback = [System.Net.Security.RemoteCertificateValidationCallback]{
			param($cbSender, $cbCertificate, $cbChain, $cbSslPolicyErrors)
			Return $true
		}

		$sslStream = New-Object System.Net.Security.SslStream($tcpClient.GetStream(), $false, $callback)
		$sslStream.AuthenticateAsClient($hostname)

		$serverCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($sslStream.RemoteCertificate)

		# Build the chain ourselves to get all intermediate/root certs
		$certChain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
		$certChain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
		$certChain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::AllFlags
		$null = $certChain.Build($serverCert)

		# Display the full chain
		Write-Host ""
		Write-Host "=== Certificate Chain for $hostname ===" -ForegroundColor Cyan
		For ($i = 0; $i -lt $certChain.ChainElements.Count; $i++) {
			$cert = $certChain.ChainElements[$i].Certificate
			$isFirst = ($i -eq 0)
			$isLast = ($i -eq ($certChain.ChainElements.Count - 1))
			$isSelfSigned = ($cert.Subject -eq $cert.Issuer)
			$prefix = If ($isFirst -and $isLast -and -not $isSelfSigned) { "Leaf" } ElseIf ($isFirst) { "Leaf" } ElseIf ($isLast -and $isSelfSigned) { "Root" } ElseIf ($isLast) { "Intermediate" } Else { "Intermediate" }
			Write-Host ""
			Write-Host "  [$prefix] $($cert.Subject)" -ForegroundColor Yellow
			Write-Host "    Issuer     : $($cert.Issuer)"
			Write-Host "    Thumbprint : $($cert.Thumbprint)"
			Write-Host "    Not Before : $($cert.NotBefore)"
			Write-Host "    Not After  : $($cert.NotAfter)"
		}
		Write-Host ""

		# Identify the top-of-chain cert (root or last available)
		$topElement = $certChain.ChainElements[$certChain.ChainElements.Count - 1]
		$topCert = $topElement.Certificate
		$topThumbprint = $topCert.Thumbprint
		$topIsSelfSigned = ($topCert.Subject -eq $topCert.Issuer)

		# Check if the top-of-chain cert is already trusted
		If ($topIsSelfSigned -and (Test-Path "Cert:\LocalMachine\Root\$topThumbprint")) {
			Write-Host -ForegroundColor Green "The root certificate ($($topCert.Subject)) is already trusted. No SSL inspection certificate detected or it is already installed."
			Return
		}

		# Incomplete chain: proxy sent leaf/intermediate but not the CA root
		# Try to fetch the issuing CA cert via AIA (Authority Information Access)
		If (-not $topIsSelfSigned) {
			Write-Host -ForegroundColor Yellow "The certificate chain is incomplete - the issuing CA certificate was not provided."
			Write-Host -ForegroundColor Yellow "Issuer: $($topCert.Issuer)"
			Write-Host ""

			# Look for AIA caIssuers URL in the top cert's extensions
			$aiaUrl = $null
			ForEach ($ext in $topCert.Extensions) {
				If ($ext.Oid.Value -eq '1.3.6.1.5.5.7.1.1') {
					# Authority Information Access extension
					$aiaText = $ext.Format($false)
					# Extract the CA Issuers URL
					If ($aiaText -match 'URL=([^\s,]+\.(?:cer|crt|der|pem|p7c))') {
						$aiaUrl = $Matches[1]
					} ElseIf ($aiaText -match 'URL=(http[^\s,]+)') {
						$aiaUrl = $Matches[1]
					}
					Break
				}
			}

			If ($aiaUrl) {
				Write-Host "Found CA issuer URL in certificate: $aiaUrl"
				Write-Host "Downloading the issuing CA certificate..."
				Try {
					$aiaBytes = (New-Object System.Net.WebClient).DownloadData($aiaUrl)
					$aiaCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$aiaBytes)
					Write-Host ""
					Write-Host "=== Downloaded CA Certificate ===" -ForegroundColor Cyan
					Write-Host "  Subject    : $($aiaCert.Subject)" -ForegroundColor White
					Write-Host "  Issuer     : $($aiaCert.Issuer)" -ForegroundColor White
					Write-Host "  Thumbprint : $($aiaCert.Thumbprint)" -ForegroundColor White
					Write-Host "  Not Before : $($aiaCert.NotBefore)" -ForegroundColor White
					Write-Host "  Not After  : $($aiaCert.NotAfter)" -ForegroundColor White
					Write-Host "  Serial     : $($aiaCert.SerialNumber)" -ForegroundColor White
					Write-Host ""

					If (Test-Path "Cert:\LocalMachine\Root\$($aiaCert.Thumbprint)") {
						Write-Host -ForegroundColor Green "The issuing CA certificate ($($aiaCert.Subject)) is already trusted."
						$aiaCert.Dispose()
						Return
					}

					$interceptCert = $aiaCert
					$interceptThumbprint = $aiaCert.Thumbprint
				} Catch {
					Write-Warning "Failed to download CA certificate from AIA URL: $_"
				}
			}

			# If AIA didn't work, we can't get the CA cert automatically
			If ($null -eq $interceptCert) {
				Write-Host -ForegroundColor Red "Could not automatically obtain the SSL inspection CA certificate."
				Write-Host -ForegroundColor Red "The proxy is not including its CA certificate in the chain and no AIA URL was found."
				Write-Host ""
				Write-Host "To resolve this manually:"
				Write-Host "  1. Ask your network administrator for the SSL inspection root certificate"
				Write-Host "  2. Or use: Install-SophosDnsCert (if this is a known Sophos deployment)"
				Return
			}
		} Else {
			# Full chain available - the root is self-signed and untrusted
			Write-Host -ForegroundColor Red "The root certificate is NOT in the trusted root store."
			Write-Host -ForegroundColor Red "This likely indicates SSL inspection is active."
			Write-Host ""
			Write-Host "=== SSL Inspection Root Certificate ===" -ForegroundColor Cyan
			Write-Host "  Subject    : $($topCert.Subject)" -ForegroundColor White
			Write-Host "  Issuer     : $($topCert.Issuer)" -ForegroundColor White
			Write-Host "  Thumbprint : $topThumbprint" -ForegroundColor White
			Write-Host "  Not Before : $($topCert.NotBefore)" -ForegroundColor White
			Write-Host "  Not After  : $($topCert.NotAfter)" -ForegroundColor White
			Write-Host "  Serial     : $($topCert.SerialNumber)" -ForegroundColor White
			Write-Host ""

			# Clone the root cert so it survives chain disposal
			$interceptCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$topCert.RawData)
			$interceptThumbprint = $interceptCert.Thumbprint
		}

		# Check for untrusted intermediate certs and clone them
		For ($i = 1; $i -lt ($certChain.ChainElements.Count - 1); $i++) {
			$intCert = $certChain.ChainElements[$i].Certificate
			$intStorePath = "Cert:\LocalMachine\CA\$($intCert.Thumbprint)"
			If (-not (Test-Path $intStorePath)) {
				$untrustedIntermediates += New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$intCert.RawData)
			}
		}

	} Catch {
		Write-Warning "Failed to connect to ${hostname}:${port} - $_"
		# Clean up cloned certs on error before returning
		If ($interceptCert) { $interceptCert.Dispose(); $interceptCert = $null }
		ForEach ($intCert in $untrustedIntermediates) { If ($intCert) { $intCert.Dispose() } }
		$untrustedIntermediates = @()
		Return
	} Finally {
		If ($serverCert) { $serverCert.Dispose() }
		If ($certChain) { $certChain.Dispose() }
		If ($sslStream) { $sslStream.Dispose() }
		If ($tcpClient) { $tcpClient.Dispose() }
	}

	If ($null -eq $interceptCert) {
		Write-Host -ForegroundColor Green "No SSL inspection certificate detected."
		Return
	}

	# Prompt for confirmation unless -Force
	If (-not $Force) {
		Write-Host -ForegroundColor Yellow "Do you want to install this certificate into the Trusted Root Certification Authorities store?"
		$response = Read-Host "Type 'YES' to confirm"
		If ($response -ne 'YES') {
			Write-Host "Aborted. No certificates were installed."
			If ($interceptCert) { $interceptCert.Dispose() }
			ForEach ($intCert in $untrustedIntermediates) { If ($intCert) { $intCert.Dispose() } }
			Return
		}
	}

	# Export and install the root cert
	Try {
		$tempCertPath = Join-Path $env:TEMP "SSLInspectionRoot_$interceptThumbprint.cer"
		$certBytes = $interceptCert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
		[System.IO.File]::WriteAllBytes($tempCertPath, $certBytes)
		Import-Certificate -FilePath $tempCertPath -CertStoreLocation Cert:\LocalMachine\Root\
		Write-Host -ForegroundColor Green "Root certificate installed successfully: $($interceptCert.Subject)"
		Remove-Item $tempCertPath -Force -ea SilentlyContinue

		# Install any untrusted intermediates
		ForEach ($intCert in $untrustedIntermediates) {
			$tempIntPath = Join-Path $env:TEMP "SSLInspectionInt_$($intCert.Thumbprint).cer"
			$intBytes = $intCert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
			[System.IO.File]::WriteAllBytes($tempIntPath, $intBytes)
			Import-Certificate -FilePath $tempIntPath -CertStoreLocation Cert:\LocalMachine\CA\
			Write-Host -ForegroundColor Green "Intermediate certificate installed: $($intCert.Subject)"
			Remove-Item $tempIntPath -Force -ea SilentlyContinue
		}

		# Configure Firefox if present (check both 64-bit and 32-bit paths)
		$firefoxPrefPaths = @(
			"C:\Program Files\Mozilla Firefox\defaults\pref\"
			"C:\Program Files (x86)\Mozilla Firefox\defaults\pref\"
		)
		ForEach ($firefoxPrefPath in $firefoxPrefPaths) {
			If (Test-Path $firefoxPrefPath) {
				Write-Host "Configuring Firefox to use the Windows certificate store"
				Set-Content (Join-Path $firefoxPrefPath "firefox-windows-truststore.js") "pref('security.enterprise_roots.enabled', true);"
				Break
			}
		}

		Write-Host ""
		Write-Host -ForegroundColor Green "Done. You may need to restart your browser for the changes to take effect."
	} Catch {
		Write-Warning "Failed to install certificate: $_"
	} Finally {
		If ($interceptCert) { $interceptCert.Dispose() }
		ForEach ($intCert in $untrustedIntermediates) {
			If ($intCert) { $intCert.Dispose() }
		}
	}

	<#
	.SYNOPSIS
		Detects and installs SSL inspection certificates by probing a remote HTTPS site.

	.DESCRIPTION
		Connects to a known-good HTTPS site and inspects the certificate chain.
		If the root certificate is not in the trusted store (indicating SSL inspection
		such as Sophos, Zscaler, or similar), the certificate details are displayed
		for review and the user is prompted to install it into the Trusted Root
		Certification Authorities store.

	.PARAMETER TestUrl
		The HTTPS URL to probe for SSL inspection. Defaults to https://dl.google.com.

	.PARAMETER Force
		Skip the confirmation prompt and install the certificate immediately.

	.EXAMPLE
		Install-SSLInspectionCert
		Probes dl.google.com, detects any SSL inspection cert, and prompts to install it.

	.EXAMPLE
		Install-SSLInspectionCert -TestUrl "https://www.microsoft.com" -Force
		Probes microsoft.com and installs the SSL inspection cert without prompting.
	#>
}

Function Install-UmbrellaDns {
	[cmdletbinding()]
	param(
		[string]$Code #Shortcode of the site you want to install
	)
	
	# Set variables if SiteCode exists in current scope
	If (Get-Variable -Name SiteCode -ErrorAction SilentlyContinue) { 
		$Code = $SiteCode 
		$Silent = $True 
	}
	
	# Start job with a unique name for better tracking
	$jobName = "UmbrellaDNSInstall-$(Get-Random)"
	$job = Start-Job -Name $jobName -ArgumentList $SiteCode, $Code, $Silent -ScriptBlock {
		param($SiteCode, $Code, $Silent)
		
		try {
			# Download and import IT scripts
			irm raw.githubusercontent.com/MauleTech/PWSH/refs/heads/main/LoadFunctions.txt | iex
			
			# Run appropriate installation command
			If (Get-Variable -Name Code -ErrorAction SilentlyContinue) {
				Write-Host "Running Install-UmbrellaDNSasJob -Code $Code"
				Install-UmbrellaDNSasJob -Code $Code
			} Else {
				Write-Host "Running Install-UmbrellaDNSasJob"
				Install-UmbrellaDNSasJob
			}
			
			# Return success status
			return @{ Status = "Success"; Message = "Installation completed successfully" }
		}
		catch {
			# Capture and return any errors
			return @{ Status = "Error"; Message = $_.Exception.Message; ErrorDetails = $_ }
		}
	}
	
	Write-Host "Installation job started with ID: $($job.Id) and Name: $jobName"
	
	# Wait for the job with a timeout and properly handle it
	try {
		$completedJob = Wait-Job -Id $job.Id -Timeout 600 # 10-minute timeout
		
		if ($completedJob.State -eq "Completed") {
			$jobResults = Receive-Job -Id $job.Id
			Write-Host "Installation job completed successfully"
			
			# Output detailed results if available
			if ($jobResults -is [hashtable] -and $jobResults.ContainsKey("Status")) {
				Write-Host "Status: $($jobResults.Status)"
				Write-Host "Message: $($jobResults.Message)"
			} else {
				# Display raw results if not in expected format
				$jobResults
			}
		}
		elseif ($completedJob.State -eq "Failed") {
			Write-Error "Installation job failed. See error details below:"
			Receive-Job -Id $job.Id
		}
		else {
			Write-Warning "Job timed out or is in an unexpected state: $($completedJob.State)"
			Write-Warning "You can check job status later with: Get-Job -Id $($job.Id)"
		}
	}
	catch {
		Write-Error "Error monitoring installation job: $_"
	}
	finally {
		# Always clean up the job
		Remove-Job -Id $job.Id -Force -ErrorAction SilentlyContinue
	}
}

Function Install-UmbrellaDNSasJob {
	<#
	.Synopsis
		Installs the Umbrella Dns Client
	.Description
		Determines the site code from IP or manually, then downloads and installs the appropriate config file for the site.
	.Exampleget-
		Install-UmbrellaDNS -Code XMPL
		Installs the agent for the site Example Org. Will prompt for silent install confirmation.
	.Notes
		For a list of site codes, go to:
		https://github.com/MauleTech/PWSH/blob/49d3876af3f2548ca106fb731cb0bf4def21a007/Scripts/Umbrella/UDNS-Client-Mapping.csv
	#>

		###Require -RunAsAdministrator
	[cmdletbinding()]
	param(
		[string]$Code #Shortcode of the site you want to install, list available at Scripts/Umbrella/UDNS-Client-Mapping.csv
	)
	$SiteConfigs = @()
	$SiteConfigs = (Invoke-WebRequest -uri "https://raw.githubusercontent.com/MauleTech/PWSH/refs/heads/main/Scripts/Umbrella/UDNS-Client-Mapping.csv" -Headers @{"Cache-Control"="no-cache"} -UseBasicParsing).Content | convertfrom-csv -Delimiter ','
	$MSIUrl = 'https://files.mauletech.com/Software/cisco-secure-client-win-5.1.9.113-predeploy-k9.zip?dl'
	
	Write-Host "Checking Status Indicator"
	$IndicKey = Get-ItemProperty -Path Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator | Select-Object -ExpandProperty UseGlobalDNS -ea SilentlyContinue
	If ($IndicKey -ne 1) {
		Write-Host "Setting Connectivity Indicator Reg Key"
		New-Item "HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator" -force -ea SilentlyContinue
		New-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator' -Name 'UseGlobalDNS' -Value 1 -PropertyType DWord -Force -ea SilentlyContinue;
	} Else {
		Write-Host -ForegroundColor Green "The Status Indicator is already set."
	}

	Write-Host "Checking Root Certificate"
	$RootCertPath = "Cert:\LocalMachine\Root\C5091132E9ADF8AD3E33932AE60A5C8FA939E824" #Thumbprint of the Cert set to expire in 2036
	If (!(Test-Path $RootCertPath -ea SilentlyContinue)) {
		Write-Host "Downloading the Umbrella Root Cert"
		$url = 'https://files.mauletech.com/Software/Cisco_Umbrella_Root_CA.cer?dl'
		$certFolder = $ITFolder + '\UmbrellaClient\'
		$certFilePath = $certFolder + 'Cisco_Umbrella_Root_CA.cer'
		Remove-Item $certFilePath -ea SilentlyContinue
		$null = (New-Item -ItemType Directory -Force -Path $certFolder)
		(New-Object System.Net.WebClient).DownloadFile($url, $certFilePath)
		Write-Host "Installing the Umbrella Root Cert"
		#& certutil -addstore -enterprise -f "Root" $certFilePath
		Import-Certificate -FilePath $certFilePath -CertStoreLocation Cert:\LocalMachine\Root\
		If(Test-Path "C:\Program Files\Mozilla Firefox\defaults\pref\") {Write-Host "Configuring Firefox to use the Cert";Set-Content "C:\Program Files\Mozilla Firefox\defaults\pref\firefox-windows-truststore.js" "pref('security.enterprise_roots.enabled', true);"}
	} Else {
		Write-Host -ForegroundColor Green "The Umbrella Root Cert is already installed."
	}

	Write-Host "Checking Umbrella DNS client."
	$OldIsInstalled = Get-Service -Name Umbrella_RC -ErrorAction SilentlyContinue
	$NewIsInstalled = Get-Service -Name csc_umbrellaagent -ErrorAction SilentlyContinue
	$UpdateAvailable = $False
	
	If ($NewIsInstalled) {
		Write-Host -ForegroundColor Green "Cisco Secure Client Umbrella DNS agent is already installed. Exiting."
		[Version]$InstalledVersion = ((Get-Item "C:\Program Files (x86)\Cisco\Cisco Secure Client\acumbrellaagent.exe").VersionInfo).ProductVersion
		[Version]$AvailableVersion = ([regex]::Match($MSIUrl, 'win-(\d+\.\d+\.\d+\.\d+)-predeploy')).Groups[1].Value
		If ($AvailableVersion -gt $InstalledVersion) {
			Write-Host "Hooray! Available version ($AvailableVersion) is greater than installed version ($InstalledVersion)."
			$UpdateAvailable = $True
		} else {
			Write-Host "Available version ($AvailableVersion) is not greater than installed version ($InstalledVersion)."
		}
	}

	If ($NewIsInstalled -and $UpdateAvailable -eq $False) {
		Write-Host -ForegroundColor Green "Cisco Secure Client Umbrella DNS agent is already installed and up to date. Exiting."
	} Else {
		If ($OldIsInstalled) {
			Write-Host "The old Umbrella Client has been detected. Updating to the new Cisco Secure Client Umbrella DNS agent"
			$OldOrgData = (Get-Content -Path $Env:ProgramData\OpenDNS\ERC\OrgInfo.json | ConvertFrom-Json).organizationId
			$DetectedSite = $SiteConfigs | Where-Object {$_.Command -match $OldOrgData}
			If ($DetectedSite) {
				Write-Host "$($DetectedSite.Site) has been detected."
				$Code = $DetectedSite.Code
			}
		}
		If ($UpdateAvailable) {
			Write-Host "The old Umbrella Client has been detected. Updating to the new Cisco Secure Client Umbrella DNS agent"
			$OldOrgData = (Get-Content -Path "$env:ProgramData\Cisco\Cisco Secure Client\Umbrella\OrgInfo.json" | ConvertFrom-Json).organizationId
			$DetectedSite = $SiteConfigs | Where-Object {$_.Command -match $OldOrgData}
			If ($DetectedSite) {
				Write-Host "$($DetectedSite.Site) has been detected."
				$Code = $DetectedSite.Code
			}
		}
		If (!$Code) {
			$Hostname = (Get-ComputerInfo -Property CsName).CsName
			$prefix = $hostname.Split('-')[0]
			If ($prefix){
				$DetectedSite = $SiteConfigs | Where-Object {$_ -match $prefix}
			}
			If ($DetectedSite) {
				Write-Host "$($DetectedSite.Site) has been detected."
				$Code = $DetectedSite.Code
			}
		}
		Write-Host "Installing Umbrella DNS client."
		$PreDNS = (Get-NetIPConfiguration | Where {$_.Netprofile.Ipv4Connectivity -Like "*Internet*"}).DnsServer.ServerAddresses
		#Write-Host "DNS Servers: $PreDNS"
		#nslookup -q=txt debug.opendns.com
		Start-Sleep -Seconds 10
		#Dowload config file index

		Function InstallAgent {
			Write-Host
			Write-Host ================ Umbrella DNS Agent Installation ================
			Write-Host "$SelectedSite"
			# Check if the site code matches "SFSW"
			If ($SelectedSite.Site -Match "Santa Fe Solid Waste Management") {
				Write-Host "Installing Santa Fe City VPN first"
				# Define URLs for downloading the Cisco AnyConnect VPN installer and configuration files
				$CityVpnExeURL = "https://files.mauletech.com/Sites/SFSW/anyconnect-win-4.6.01103-core-vpn-webdeploy-k9.exe?dl"
				$CityVpnConfigURL = "https://files.mauletech.com/Sites/SFSW/VPN.exe?dl"
				
				# Download the VPN installer and configuration files to the IT folder on the system drive
				# Get-FileDownload is a custom function that downloads files and returns an array with status and file path
				$CityVpnExeDownload = Get-FileDownload -URL $CityVpnExeURL -SaveToFolder $ITFolder\
				$CityVpnConfigDownload = Get-FileDownload -URL $CityVpnConfigURL -SaveToFolder $ITFolder\
				
				# Remove any existing Umbrella DNS installation that might conflict with the VPN client
				Uninstall-UmbrellaDNS
				
				# Install the Cisco AnyConnect VPN client with quiet installation parameters
				# /quiet /qn - Runs the installer silently without user interaction
				$CityVPNExe = $CityVpnExeDownload[-1]
				Write-Host "Start-Process -FilePath $CityVPNExe -ArgumentList '/quiet /qb' -Wait -PassThru"
				Start-Process -FilePath $CityVPNExe -ArgumentList '/quiet /qb' -Wait -PassThru
				# Apply the VPN configuration file to the installed Cisco Secure Client
				# -y: Automatically answer yes to all prompts
				# -o: Specify the output directory for the configuration
				$ConfigSFX = $CityVpnConfigDownload[-1]
				Write-Host "& $ConfigSFX -y -o'C:\ProgramData\Cisco\Cisco Secure Client'"
				& $ConfigSFX -y -o'C:\ProgramData\Cisco\Cisco Secure Client'
			} Else {$SelectedSite.Site}
			Write-Host Downloading the agent for $SelectedSite.Site
			$msiFolder = $ITFolder + '\UmbrellaClient\'
			#$Command = "msiexec /i " + $msiFilePath + " /qn " + $SelectedSite.Command

			$null = (New-Item -ItemType Directory -Force -Path $msiFolder)
			#If (Test-Path $msiFilePath) { Remove-Item $msiFilePath}
			$DownloadFileInfo = Get-FileDownload -URL $MSIUrl -SaveToFolder $msiFolder
			$DownloadFilePath = $DownloadFileInfo[-1]
			Get-Item $DownloadFilePath | Unblock-File

			Expand-Archive -Path $DownloadFilePath -DestinationPath $msiFolder
			Set-Location -Path $msiFolder

			#Write-Host Disabling Windows Defender Real Time Scanning
			#Set-MpPreference -DisableRealtimeMonitoring $True -ErrorAction SilentlyContinue
			Write-Host "Installing the agent for $($SelectedSite.Site)"
			Set-Location -Path $msiFolder
			Write-Host "Installing Cisco Secure Client CORE"
			$CoreMsi = $(Get-ChildItem -Path $msiFolder -Filter "*core*").FullName
			Start-Process 'msiexec.exe' -ArgumentList "/package $CoreMsi /norestart /passive PRE_DEPLOY_DISABLE_VPN=0" -Wait
			Write-Host "Installing Umbrella Module"
			$UmbrellaMsi = $(Get-ChildItem -Path $msiFolder -Filter "*umbrella-predeploy*").FullName
			Start-Process 'msiexec.exe' -ArgumentList "/package $UmbrellaMsi /norestart /passive" -Wait
			Write-Host "Installing Diagnostics and Repair Tool"
			$DartMsi = $(Get-ChildItem -Path $msiFolder -Filter "*dart-predeploy*").FullName
			Start-Process 'msiexec.exe' -ArgumentList "/package $DartMsi /norestart /passive" -Wait
			#$Command | Invoke-Expression | Wait-Process
			Write-Host "Creating Org File"
				# Define the input string
				$inputString = $SelectedSite.Command
				# Split the string into key-value pairs
				$pairs = $inputString -split ' '
				# Create a hashtable to store the required key-value pairs
				$data = @{}
				# Map the old keys to the new keys
				$keyMapping = @{
					'ORG_ID' = 'organizationId'
					'ORG_FINGERPRINT' = 'fingerprint'
					'USER_ID' = 'userId'
				}
				# Iterate over each pair and add the required key-value pairs to the hashtable
				foreach ($pair in $pairs) {
					$key, $value = $pair -split '='
					if ($keyMapping.ContainsKey($key)) {
						$data[$keyMapping[$key]] = $value
					}
				}
				# Create an ordered dictionary
				$orderedData = [ordered]@{}
				# Add the key-value pairs in the desired order
				$orderedData['organizationId'] = $data['organizationId']
				$orderedData['fingerprint'] = $data['fingerprint']
				$orderedData['userId'] = $data['userId']
				$orderedData
				$orderedData | ConvertTo-Json | Out-File -FilePath "$env:ProgramData\Cisco\Cisco Secure Client\Umbrella\OrgInfo.json"

				Write-Host "Restarting Services"
				Restart-Service -Name csc_umbrellaagent -ErrorAction SilentlyContinue

				#Cleanup
				Set-Location ..
				#Remove-Item -Path $msiFolder -Recurse -Force -ErrorAction SilentlyContinue

			#nslookup -q=txt debug.opendns.com
			#Start-Sleep -Seconds 30
			#$PostDNS = (Get-NetIPConfiguration | Where {$_.Netprofile.Ipv4Connectivity -Like "*Internet*"}).DnsServer.ServerAddresses
			#Write-Host "DNS Servers: $PostDNS"
			Get-Service -Name csc_umbrellaagent
			#BREAK
		} #End of InstallAgent

		Function Show-Menu {
			param (
				[string]$Title = 'Site Selection'
			)
			#Clear-Host
			Write-Host "Umbrella DNS Agent Installer"
			Write-Host
			Write-Host "================ $Title ================"
			Foreach ($Site in $SiteConfigs) {
				Write-Host "Enter "$Site.Code"`t for "$Site.Site
			}
			Write-Host "Enter 'Q' to quit"
			Write-Host
		} #End of Show-Menu

		Function Create-Menu {
			$selection = $null
			#Do {
				Show-Menu -Title 'Site Selection'
				If (!($selection)) { $selection = Read-Host "Please make a selection" }
				$SelectedSite = $SiteConfigs.Where( { $PSItem.Code -like $selection })
				If ($selection -eq 'q') { Break }
				If ($SelectedSite) {
					Write-Host
					Write-Host Selection Confirmed: $SelectedSite.Site
					InstallAgent
				} Else {
					$selection = Read-Host "Invalid code. Please make a valid selection"
				}
			#} Until ($selection -eq 'q')
		} #End of Create-Menu

		# Check for preassigned site code, offer choices If not
		If (Get-Variable -Name SiteCode -ErrorAction SilentlyContinue) { $Code = $SiteCode ; $Silent = $True }
		If ($Code) {
			$SelectedSite = $SiteConfigs.Where( { $PSItem.Code -like $Code })
			If ($SelectedSite) {
				InstallAgent
			} Else {
				Do {
					Show-Menu -Title 'Site Selection'
					$selection = Read-Host "Invalid code. Please make a valid selection"
				}
				Until ($selection -eq 'q')
			}
		} Else {
			Write-Host "Attempting to determine location"
			$DetectedIP = irm https://icanhazip.com
			$searchterm = '*' + $DetectedIP + '*'
			$DetectedSite = $SiteConfigs.Where( { $PSItem.ExtIPs -like $searchterm })
			If ($DetectedSite) {
				$DetectedCode = $DetectedSite.Code
				$DetectedTitle = $DetectedSite.Site

				If ($Auto) {
					#Silently install automatically
					Write-Host Automatic mode, hold on!
					$SelectedSite = $DetectedSite
					$Silent = $True
					InstallAgent
				} Else {
					#Prompt for auto install
					$message = "Based on your external IP address of $DetectedIP, you are at $DetectedTitle"
					$question = 'Do you want to proceed installing the agent for this site?'
					$choices = New-Object Collections.ObjectModel.Collection[Management.Automation.Host.ChoiceDescription]
					$choices.Add((New-Object Management.Automation.Host.ChoiceDescription -ArgumentList '&Yes'))
					$choices.Add((New-Object Management.Automation.Host.ChoiceDescription -ArgumentList '&No'))
					$decision = $Host.UI.PromptForChoice($message, $question, $choices, 0)
					If ($decision -eq 0) {
						Write-Host "Selection Confirmed: $DetectedTitle"
						$SelectedSite = $DetectedSite
						InstallAgent
						BREAK
					} Else {
						Write-Host Generating a site selection menu
						Create-Menu
					}
					#Pause
				}
			} Else {
				Write-Host No site detected based on your external IP address
				Create-Menu
			}
		}
	}
}

Function Install-UmbrellaDnsCert {
	Write-Host "Checking Root Certificate"
	$RootCertPath = "Cert:\LocalMachine\Root\C5091132E9ADF8AD3E33932AE60A5C8FA939E824" #Thumbprint of the Cert set to expire in 2036
	If (!(Test-Path $RootCertPath -ea SilentlyContinue)) {
		Write-Host "Downloading the Umbrella Root Cert"
		$url = 'https://files.mauletech.com/Software/Cisco_Umbrella_Root_CA.cer?dl'
		$certFolder = $ITFolder + '\UmbrellaClient\'
		$certFilePath = $certFolder + 'Cisco_Umbrella_Root_CA.cer'
		Remove-Item $certFilePath -ea SilentlyContinue
		$null = (New-Item -ItemType Directory -Force -Path $certFolder)
		(New-Object System.Net.WebClient).DownloadFile($url, $certFilePath)
		Write-Host "Installing the Umbrella Root Cert"
		#& certutil -addstore -enterprise -f "Root" $certFilePath
		Import-Certificate -FilePath $certFilePath -CertStoreLocation Cert:\LocalMachine\Root\
		If(Test-Path "C:\Program Files\Mozilla Firefox\defaults\pref\") {Write-Host "Configuring Firefox to use the Cert";Set-Content "C:\Program Files\Mozilla Firefox\defaults\pref\firefox-windows-truststore.js" "pref('security.enterprise_roots.enabled', true);"}
	} Else {
		Write-Host -ForegroundColor Green "The Umbrella Root Cert is already installed."
	}
}

Function Install-UnifiEndpoint {
	<#
	.SYNOPSIS
		Installs or upgrades UniFi Endpoint for Windows, the app that UniFi Remote Desktop pairs with.
	.DESCRIPTION
		Finds the latest release of the UniFi Endpoint MSI, checks it against the SHA256 published by
		Ubiquiti and its code signature, and installs it silently for all users. The MSI does not include
		the .NET 10 Desktop Runtime or the Visual C++ runtime that the app needs, so those are installed
		first from Microsoft if they are missing.

		Upgrades keep the existing settings and do not trigger the MSI's Remote Desktop removal step.
		Newer versions are never downgraded.

		Installing the app does not give anyone remote control of the PC. Ubiquiti has no supported way to
		approve a PC for a site in advance. Each PC is paired once with a one-use code from Site Manager,
		and the steps are shown after the install. OrgDomain only controls which organization users sign in
		to. It does not pair the PC.

		Must run from an elevated 64-bit PowerShell session, either as an administrator or as SYSTEM from an
		RMM. Supports -WhatIf, which does not need elevation.
	.PARAMETER OrgDomain
		The UniFi organization (Fabric) domain to pre-fill on the sign-in screen, e.g. example.ui.com
	.PARAMETER EnforceOrgDomain
		Locks sign-in to OrgDomain so users cannot change it. Requires OrgDomain. An existing lock is kept if
		this is left out. Use -EnforceOrgDomain:$false to remove it.
	.PARAMETER Launch
		Opens UniFi Endpoint for the logged-on user after the install, ready for the pairing code.
	.PARAMETER EnrollmentUrl
		A one-time UniFi Remote install link generated in Site Manager for this PC. Must be an https link on
		ui.com. It is used after UniFi Endpoint is installed.
		UNTESTED: this follows reports from other admins, not Ubiquiti documentation. They report that a link
		works once, expires after 15 minutes, and is tied to one PC. On a slow connection, install first
		without a link, then run this again with a new link.
	.PARAMETER AcceptUniFiTerms
		Accepts Ubiquiti's Terms of Service on behalf of your organization when the EnrollmentUrl installer
		asks. Without it, the person running this answers the prompt. Required with EnrollmentUrl when
		nobody can answer, such as when running as SYSTEM.
	.PARAMETER Force
		Reinstalls UniFi Endpoint even if the latest version is already installed. Also use this to change
		OrgDomain on a PC that is already up to date.
	.EXAMPLE
		Install-UnifiEndpoint
		Installs or upgrades UniFi Endpoint, then shows how to pair the PC in Site Manager.
	.EXAMPLE
		Install-UnifiEndpoint -Launch
		Installs UniFi Endpoint and opens it so a technician at the PC can enter the pairing code.
	.EXAMPLE
		Install-UnifiEndpoint -OrgDomain example.ui.com -EnforceOrgDomain
		Installs UniFi Endpoint and only allows sign-in to example.ui.com.
	.EXAMPLE
		Install-UnifiEndpoint -EnrollmentUrl $Link -AcceptUniFiTerms
		Installs UniFi Endpoint, then uses a Site Manager install link and accepts Ubiquiti's terms.
	.OUTPUTS
		PSCustomObject with Version, PreviousVersion, DotNetVersion, RebootRequired and Enrollment properties.
		Enrollment is PairingRequired, NotChecked (the app was already installed, so it may be paired),
		LinkSucceeded, LinkFailed, NotInstalled (the install was declined) or WhatIf.
	.NOTES
		Remote Desktop needs Site Manager 5.13.1 or newer with Early Access turned on, and is reported to
		work only on Windows 11.
		The MSI log is C:\Program Files\MauleTech\Logs\UniFiEndpoint-Install.log.
	.LINK
		https://help.ui.com/hc/en-us/articles/40084569486871-Deploying-UniFi-Endpoint-For-Windows-at-Scale
	.LINK
		https://blog.ui.com/article/introducing-unifi-remote
	#>
	[CmdletBinding(SupportsShouldProcess)]
	Param(
		# These values go on the msiexec command line, so only plain host names are allowed
		[ValidatePattern('^(?=.{1,253}\z)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\z')]
		[string]$OrgDomain,
		[switch]$EnforceOrgDomain,
		[switch]$Launch,
		[uri]$EnrollmentUrl,
		[switch]$AcceptUniFiTerms,
		[switch]$Force
	)

	Function Test-TrustedUrl {
		# True only for https URLs on one of the given domains or their subdomains
		Param([uri]$Url, [string[]]$Domain)
		If (-not $Url -or -not $Url.IsAbsoluteUri -or $Url.Scheme -ne 'https' -or -not $Url.IsDefaultPort -or $Url.UserInfo) { Return $false }
		ForEach ($Name in $Domain) {
			If ($Url.Host -eq $Name -or $Url.Host.EndsWith(".$Name", [StringComparison]::OrdinalIgnoreCase)) { Return $true }
		}
		Return $false
	}

	Function Assert-Signer {
		# Stops unless the file has a valid signature from the expected organization
		Param([string]$Path, [string]$Organization)
		$Signature = Get-AuthenticodeSignature -FilePath $Path
		$Subject = "$($Signature.SignerCertificate.Subject)"
		If ($Signature.Status -ne 'Valid' -or $Subject -notmatch ('(^|, )O="?' + [regex]::Escape($Organization))) {
			Remove-Item -Path $Path -Force -Confirm:$false -ErrorAction SilentlyContinue
			Throw "$(Split-Path -Path $Path -Leaf) is not signed by $Organization (status: $($Signature.Status), signer: $Subject). The file was removed."
		}
		Write-Verbose "Signature verified: $Subject"
	}

	Function Get-LatestEndpointRelease {
		$Product = 'uid-identity-standard-desktop-app-msi'
		$Api = "https://fw-update.ui.com/api/v2/firmware-latest?filter=eq~~product~~$Product&filter=eq~~platform~~windows&filter=eq~~channel~~release"
		$Release = (Invoke-RestMethod -Uri $Api -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop)._embedded.firmware |
			Where-Object { $_.product -eq $Product -and $_.channel -eq 'release' } | Select-Object -First 1
		If (-not $Release) { Throw 'Ubiquiti did not return a UniFi Endpoint release for Windows.' }
		# Versions look like v4.1.3+341, and the MSI uses 4.1.3.341
		If ("$($Release.version)" -notmatch '^v?(\d+\.\d+\.\d+)\+(\d+)$') { Throw "Unexpected UniFi Endpoint version format: $($Release.version)" }
		$Version = [version]"$($Matches[1]).$($Matches[2])"
		If ("$($Release.sha256_checksum)" -notmatch '^[0-9a-fA-F]{64}$') { Throw "Ubiquiti did not publish a SHA256 checksum for UniFi Endpoint $Version." }
		$Url = [uri]$Release._links.data.href
		If (-not (Test-TrustedUrl -Url $Url -Domain 'ui.com', 'ubnt.com')) { Throw "Unexpected UniFi Endpoint download location: $Url" }
		[pscustomobject]@{ Version = $Version; Url = $Url; Sha256 = $Release.sha256_checksum }
	}

	Function Get-InstalledEndpoint {
		# The upgrade code is the same for every version, unlike the display name and product code
		$Installer = New-Object -ComObject WindowsInstaller.Installer
		Try {
			ForEach ($Code in @($Installer.RelatedProducts('{824BAD86-C56C-4D5F-9697-95BA4A8BE9F4}'))) {
				$Entry = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$Code" -ErrorAction SilentlyContinue
				$Parsed = $null
				If ($Entry -and [version]::TryParse("$($Entry.DisplayVersion)", [ref]$Parsed)) {
					[pscustomobject]@{ Version = $Parsed; ProductCode = $Code }
				}
			}
		} Finally {
			$null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($Installer)
		}
	}

	Function Get-DesktopRuntime {
		# Reads the shared framework folder, because dotnet.exe is often not on PATH under SYSTEM
		Param([string]$Architecture)
		$Root = Join-Path -Path $env:ProgramFiles -ChildPath 'dotnet'
		# On ARM64 Windows the x64 runtime lives in its own subfolder
		If ($NativeArch -eq 'ARM64' -and $Architecture -eq 'x64') { $Root = Join-Path -Path $Root -ChildPath 'x64' }
		Get-ChildItem -Path (Join-Path -Path $Root -ChildPath 'shared\Microsoft.WindowsDesktop.App') -Directory -ErrorAction SilentlyContinue | ForEach-Object {
			$Parsed = $null
			If ([version]::TryParse($_.Name, [ref]$Parsed) -and $Parsed.Major -eq 10) { $Parsed }
		} | Sort-Object -Descending | Select-Object -First 1
	}

	Function Test-VCRuntime {
		$Key = "HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\$(If ($NativeArch -eq 'ARM64') { 'ARM64' } Else { 'X64' })"
		$Entry = Get-ItemProperty -Path $Key -ErrorAction SilentlyContinue
		# Libraries built with current compilers can crash on runtimes older than 14.40
		Return ($Entry -and $Entry.Installed -eq 1 -and $Entry.Major -eq 14 -and $Entry.Minor -ge 40)
	}

	Function Invoke-Setup {
		# Runs an installer, stops on failure, and returns $true if it needs a reboot
		Param([string]$Name, [string]$FilePath, [string]$Arguments, [int[]]$AlsoOk = @(), [string]$LogPath)
		$Process = Start-Process -FilePath $FilePath -ArgumentList $Arguments -Wait -PassThru -ErrorAction Stop
		$Code = $Process.ExitCode
		If ($Code -in 3010, 1641) { Return $true }
		If ($Code -eq 0 -or $Code -in $AlsoOk) { Return $false }
		$Reason = Switch ($Code) {
			1602 { 'the install was cancelled' }
			1603 { 'fatal error during installation' }
			1618 { 'another installation is in progress, try again when it finishes' }
			1625 { 'blocked by system policy' }
			Default { 'see the exit code' }
		}
		Throw "$Name failed with exit code $Code ($Reason).$(If ($LogPath) { " Log: $LogPath" })"
	}

	Function New-PrivateFolder {
		# Installers run elevated from here, so only Administrators and SYSTEM may write to it
		Param([string]$Path)
		If (Test-Path -Path $Path) { Return }
		$null = New-Item -Path $Path -ItemType Directory -Confirm:$false -ErrorAction Stop
		$null = & "$env:SystemRoot\System32\icacls.exe" $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
		If ($LASTEXITCODE -ne 0) { Throw "Could not restrict access to $Path (icacls exit code $LASTEXITCODE)." }
	}

	Function Get-MsiProductCode {
		Param([string]$Path)
		$Installer = New-Object -ComObject WindowsInstaller.Installer
		$Database = $View = $Record = $null
		Try {
			$Database = $Installer.OpenDatabase($Path, 0)
			$View = $Database.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = 'ProductCode'")
			$null = $View.Execute()
			$Record = $View.Fetch()
			[string]$Record.StringData(1)
		} Finally {
			# Release the file so msiexec can open it
			ForEach ($Com in $Record, $View, $Database, $Installer) {
				If ($Com) { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($Com) }
			}
		}
	}

	# ---- Checks ----
	$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
	$IsAdmin = ([Security.Principal.WindowsPrincipal]$Identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
	If (-not $IsAdmin -and -not $WhatIfPreference) { Throw 'Run this from an elevated PowerShell session.' }
	# Some RMM agents launch 32-bit PowerShell, which sees the 32-bit registry and Program Files (x86)
	If (-not [Environment]::Is64BitOperatingSystem) { Throw 'UniFi Endpoint needs 64-bit Windows.' }
	If (-not [Environment]::Is64BitProcess) {
		Throw "Run this from 64-bit PowerShell. From a 32-bit host, use $env:SystemRoot\sysnative\WindowsPowerShell\v1.0\powershell.exe"
	}
	If ($EnforceOrgDomain -and -not $OrgDomain) { Throw 'EnforceOrgDomain needs OrgDomain.' }
	If ($EnrollmentUrl) {
		# Check everything before the install, because the link only works once. Never print the link.
		If (-not (Test-TrustedUrl -Url $EnrollmentUrl -Domain 'ui.com')) { Throw 'EnrollmentUrl must be an https link on ui.com, copied from Site Manager.' }
		$Unattended = $Identity.IsSystem -or -not [Environment]::UserInteractive -or [Console]::IsInputRedirected -or
			@([Environment]::GetCommandLineArgs() -match '^[-/]noni').Count -gt 0
		If ($Unattended -and -not $AcceptUniFiTerms) {
			Throw "Nobody can answer the Terms of Service prompt in this session. If your organization accepts Ubiquiti's terms, add -AcceptUniFiTerms."
		}
	} ElseIf ($AcceptUniFiTerms) {
		Write-Warning 'AcceptUniFiTerms only applies with EnrollmentUrl and was ignored.'
	}

	$OS = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
	If ($OS.InstallationType -ne 'Client' -or [int]$OS.CurrentBuildNumber -lt 22000) {
		Write-Warning "UniFi Remote Desktop is reported to work only on Windows 11. This is $($OS.ProductName). UniFi Endpoint may install, but remote control may not work."
	}

	$DownloadFolder = Join-Path -Path $env:TEMP -ChildPath ('UniFiEndpoint_' + [guid]::NewGuid().ToString('N'))
	# Not under C:\IT, because standard users can write there and msiexec writes this log elevated
	$LogFolder = Join-Path -Path $env:ProgramFiles -ChildPath 'MauleTech\Logs'
	$MsiLog = Join-Path -Path $LogFolder -ChildPath 'UniFiEndpoint-Install.log'
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
	# $env:PROCESSOR_ARCHITECTURE reports AMD64 inside x64 emulation on ARM64, so read the native value
	$NativeArch = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE).PROCESSOR_ARCHITECTURE
	$RebootRequired = $false

	# ---- Versions ----
	$MinVersion = [version]'4.1.2'
	$Latest = Get-LatestEndpointRelease
	If ($Latest.Version -lt $MinVersion) { Throw "The latest UniFi Endpoint release ($($Latest.Version)) does not support Remote Desktop, which needs $MinVersion or newer." }
	$Installed = Get-InstalledEndpoint | Sort-Object -Property Version -Descending | Select-Object -First 1
	$PreviousVersion = If ($Installed) { $Installed.Version } Else { $null }
	Write-Host "Latest UniFi Endpoint: $($Latest.Version). Installed: $(If ($PreviousVersion) { $PreviousVersion } Else { 'none' })" -ForegroundColor Cyan
	$NeedsInstall = -not $PreviousVersion -or $PreviousVersion -lt $Latest.Version -or ($Force -and $PreviousVersion -eq $Latest.Version)

	Try {
		# ---- Prerequisites ----
		# On ARM64 the app is native but its services are x64, so both runtimes are needed
		$Architectures = If ($NativeArch -eq 'ARM64') { 'arm64', 'x64' } Else { , 'x64' }
		$DotNet = $null
		ForEach ($Architecture in $Architectures) {
			If (Get-DesktopRuntime -Architecture $Architecture) { Continue }
			If (-not $PSCmdlet.ShouldProcess(".NET 10 Desktop Runtime ($Architecture)", 'Download from Microsoft and install')) { Continue }
			If (-not $DotNet) {
				$Channel = Invoke-RestMethod -Uri 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json' -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
				$DotNet = $Channel.releases | Where-Object { $_.windowsdesktop.version -eq $Channel.'latest-runtime' } | Select-Object -First 1
			}
			$File = $DotNet.windowsdesktop.files | Where-Object { $_.name -eq "windowsdesktop-runtime-win-$Architecture.exe" } | Select-Object -First 1
			If (-not $File -or "$($File.hash)" -notmatch '^[0-9a-fA-F]{128}$' -or -not (Test-TrustedUrl -Url $File.url -Domain 'microsoft.com')) {
				Throw "Could not find a verified .NET 10 Desktop Runtime download for $Architecture."
			}
			Write-Host "Installing .NET Desktop Runtime $($DotNet.windowsdesktop.version) ($Architecture)" -ForegroundColor Cyan
			New-PrivateFolder -Path $DownloadFolder
			$Setup = (Get-FileDownload -URL $File.url -SaveToFolder $DownloadFolder -Checksum $File.hash)[-1]
			Assert-Signer -Path $Setup -Organization 'Microsoft Corporation'
			# 1638 = a newer version is already installed
			If (Invoke-Setup -Name '.NET Desktop Runtime' -FilePath $Setup -Arguments '/install /quiet /norestart' -AlsoOk 1638) { $RebootRequired = $true }
			If (-not (Get-DesktopRuntime -Architecture $Architecture)) { Throw "The .NET 10 Desktop Runtime ($Architecture) was not found after the install." }
		}

		If (-not (Test-VCRuntime) -and $PSCmdlet.ShouldProcess('Visual C++ runtime', 'Download from Microsoft and install')) {
			Write-Host 'Installing the Visual C++ runtime' -ForegroundColor Cyan
			# Microsoft publishes no checksum for this link, so the signature is the check. The ARM64 package also installs the x64 files.
			$VCName = "vc_redist.$(If ($NativeArch -eq 'ARM64') { 'arm64' } Else { 'x64' }).exe"
			New-PrivateFolder -Path $DownloadFolder
			$Setup = (Get-FileDownload -URL "https://aka.ms/vs/17/release/$VCName" -SaveToFolder $DownloadFolder -FileName $VCName)[-1]
			Assert-Signer -Path $Setup -Organization 'Microsoft Corporation'
			If (Invoke-Setup -Name 'Visual C++ runtime' -FilePath $Setup -Arguments '/install /quiet /norestart' -AlsoOk 1638) { $RebootRequired = $true }
		}

		# ---- UniFi Endpoint ----
		If (-not $NeedsInstall) {
			Write-Host "UniFi Endpoint $PreviousVersion is already up to date." -ForegroundColor Green
			If ($OrgDomain) { Write-Warning 'OrgDomain was not applied because nothing was installed. Add -Force to change it.' }
			If ($Launch) { Write-Warning 'Launch only applies when UniFi Endpoint is installed or upgraded. Open it from the Start menu.' }
		} ElseIf ($PSCmdlet.ShouldProcess("UniFi Endpoint $($Latest.Version)", 'Download from Ubiquiti and install')) {
			New-PrivateFolder -Path $DownloadFolder
			$Msi = (Get-FileDownload -URL $Latest.Url -SaveToFolder $DownloadFolder -FileName "UniFi-Endpoint-$($Latest.Version).msi" -Checksum $Latest.Sha256)[-1]
			Assert-Signer -Path $Msi -Organization 'UBIQUITI INC.'

			$null = New-Item -Path $LogFolder -ItemType Directory -Force -Confirm:$false
			$MsiArguments = "/i `"$Msi`" /quiet /norestart /l*v `"$MsiLog`""
			If ($OrgDomain) { $MsiArguments += " ORG_DOMAIN=$OrgDomain" }
			# Left out unless asked for, so the MSI keeps an existing lock
			If ($PSBoundParameters.ContainsKey('EnforceOrgDomain')) { $MsiArguments += " ENFORCE_CONFIG_ORG_DOMAIN=$([int][bool]$EnforceOrgDomain)" }
			If ($Launch) { $MsiArguments += ' LAUNCH_AFTER_INSTALL=1' }
			# msiexec does nothing useful for a product that is already installed unless told to reinstall it
			If ($Installed -and $Installed.ProductCode -eq (Get-MsiProductCode -Path $Msi)) { $MsiArguments += ' REINSTALL=ALL REINSTALLMODE=vomus' }

			Write-Host "Installing UniFi Endpoint $($Latest.Version)" -ForegroundColor Cyan
			If (Invoke-Setup -Name 'UniFi Endpoint' -FilePath "$env:SystemRoot\System32\msiexec.exe" -Arguments $MsiArguments -LogPath $MsiLog) { $RebootRequired = $true }
			$Installed = Get-InstalledEndpoint | Sort-Object -Property Version -Descending | Select-Object -First 1
			If (-not $Installed -or $Installed.Version -lt $Latest.Version) { Throw "UniFi Endpoint $($Latest.Version) was not found after the install. Log: $MsiLog" }
			Write-Host "UniFi Endpoint $($Installed.Version) is installed." -ForegroundColor Green
		}
	} Finally {
		If (Test-Path -Path $DownloadFolder) { Remove-Item -Path $DownloadFolder -Recurse -Force -Confirm:$false -ErrorAction SilentlyContinue }
	}

	# ---- Remote Desktop enrollment ----
	If ($WhatIfPreference) {
		$Enrollment = 'WhatIf'
		If ($EnrollmentUrl) { $null = $PSCmdlet.ShouldProcess('UniFi Remote Desktop', 'Enroll this PC with the Site Manager install link') }
	} ElseIf (-not $Installed) {
		$Enrollment = 'NotInstalled'
		Write-Host 'UniFi Endpoint was not installed, so there is nothing to pair.' -ForegroundColor Yellow
	} ElseIf ($EnrollmentUrl -and $PSCmdlet.ShouldProcess('UniFi Remote Desktop', 'Enroll this PC with the Site Manager install link')) {
		Write-Host 'Enrolling this PC with the Site Manager install link' -ForegroundColor Cyan
		# The script is fixed and the link travels in an environment variable, so the link cannot inject code and
		# does not show up in process command lines. -EncodedCommand is avoided because it writes CLIXML to
		# captured output, such as RMM logs. Exit code 90 = the link could not be downloaded.
		$ChildCommand = @'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$Link = $env:UNIFI_ENROLLMENT_URL
Remove-Item -Path Env:\UNIFI_ENROLLMENT_URL, Env:\UNIFI_ENROLLMENT_SCRIPT
Try { $Script = Invoke-RestMethod -Uri $Link -UseBasicParsing -ErrorAction Stop } Catch { Write-Host "Could not use the install link: $($_.Exception.Message)"; Exit 90 }
Remove-Variable -Name Link
Invoke-Expression $Script
'@
		$ChildArguments = '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'Invoke-Expression $env:UNIFI_ENROLLMENT_SCRIPT'
		$PowerShellExe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
		Try {
			$env:UNIFI_ENROLLMENT_URL = $EnrollmentUrl.AbsoluteUri
			$env:UNIFI_ENROLLMENT_SCRIPT = $ChildCommand
			If ($AcceptUniFiTerms) {
				'Y' | & $PowerShellExe @ChildArguments | Out-Host
			} Else {
				& $PowerShellExe @ChildArguments | Out-Host
			}
			$EnrollExit = $LASTEXITCODE
		} Finally {
			Remove-Item -Path Env:\UNIFI_ENROLLMENT_URL, Env:\UNIFI_ENROLLMENT_SCRIPT -Confirm:$false -ErrorAction SilentlyContinue
		}
		If ($EnrollExit -eq 0) {
			$Enrollment = 'LinkSucceeded'
			Write-Host 'The install link finished. Check that the PC shows as online in Site Manager > Clients.' -ForegroundColor Green
		} Else {
			$Enrollment = 'LinkFailed'
			$Hint = Switch ($EnrollExit) {
				7 { 'The terms were probably not accepted.' }
				90 { 'The link was probably already used or expired.' }
				Default { 'See the output above.' }
			}
			Write-Host "UniFi Endpoint is installed, but the install link failed with exit code $EnrollExit. $Hint Generate a new link and try again, or use a pairing code." -ForegroundColor Red
		}
	} Else {
		$Enrollment = If ($PreviousVersion) { 'NotChecked' } Else { 'PairingRequired' }
	}

	If ($Enrollment -in 'PairingRequired', 'NotChecked', 'LinkFailed') {
		Write-Host "`nTo allow remote control of this PC$(If ($Enrollment -eq 'NotChecked') { ', if it is not paired yet' }):" -ForegroundColor Yellow
		Write-Host '  1. In Site Manager (unifi.ui.com), open Clients, select this PC and click UniFi Remote Desktop to get a pairing code.'
		Write-Host '     If the option is missing, turn on Early Access in your UI account and in Site Manager.'
		Write-Host '  2. On this PC, open UniFi Endpoint, enter the code and turn on Remote Desktop.'
		Write-Host '     Do this at the PC itself. Pairing is reported to fail from an RDP session.'
	}
	If ($RebootRequired) { Write-Host 'Restart this PC to finish the install.' -ForegroundColor Yellow }

	$Runtime = Get-DesktopRuntime -Architecture $Architectures[0]
	[pscustomobject]@{
		Version         = If ($Installed) { $Installed.Version } Else { $null }
		PreviousVersion = $PreviousVersion
		DotNetVersion   = $Runtime
		RebootRequired  = $RebootRequired
		Enrollment      = $Enrollment
	}
}

Function Install-WindowsMcpPrereqs {
	<#
	.SYNOPSIS
		Installs the Windows-MCP prerequisites (Python 3.13+ and uv) for all users on this machine.
	.DESCRIPTION
		Python is installed machine-wide (C:\Program Files\Python313) with winget using --scope machine.
		The Python folder and its Scripts folder are added to the Machine PATH if they are missing.

		uv is installed to C:\Program Files\uv from the latest astral-sh/uv GitHub release for the
		native OS architecture. The release zip is checked against the SHA256 file published with the
		same release before uv.exe, uvx.exe and uvw.exe are extracted, and the folder is then added to
		the Machine PATH. (The default uv installer is per-user only, and it does not verify its download.)
		Because this is an unmanaged install, "uv self update" is disabled. Re-run with -Force to update uv.

		Safe to re-run. Supports -WhatIf. Must run from an elevated 64-bit PowerShell session, either as an
		administrator or as SYSTEM from an RMM. If winget is missing, Install-WinGet is tried first, but that
		only works for a logged-on administrator, not for SYSTEM.
	.PARAMETER PythonId
		The winget package ID used to install Python. Default: Python.Python.3.13
	.PARAMETER MinPython
		The lowest machine-wide Python version that counts as already installed. Default: 3.13
	.PARAMETER UvDir
		The folder uv is installed to and added to the Machine PATH. Default: C:\Program Files\uv
		Use an admin-only folder, because any folder on the Machine PATH is trusted by every user.
	.PARAMETER Force
		Reinstall uv from the latest release even if uv.exe is already in UvDir.
	.EXAMPLE
		Install-WindowsMcpPrereqs
		Installs Python 3.13 and uv for all users, skipping anything already installed.
	.EXAMPLE
		Install-WindowsMcpPrereqs -WhatIf
		Shows what would be installed and which PATH entries would be added without changing anything.
	.EXAMPLE
		Install-WindowsMcpPrereqs -Force -Verbose
		Updates uv to the latest release with detailed logging.
	.OUTPUTS
		PSCustomObject with Python, PythonPath, Uv, UvPath and PathChanged properties.
	.LINK
		https://docs.astral.sh/uv/getting-started/installation/
	.LINK
		https://learn.microsoft.com/en-us/windows/package-manager/winget/returnCodes
	#>
	[CmdletBinding(SupportsShouldProcess)]
	Param(
		[ValidateNotNullOrEmpty()][string]$PythonId = 'Python.Python.3.13',
		[version]$MinPython = '3.13',
		[ValidateNotNullOrEmpty()][string]$UvDir = (Join-Path -Path $env:ProgramFiles -ChildPath 'uv'),
		[switch]$Force
	)

	Function Get-MachinePython {
		Param([version]$Minimum)
		$Root = 'HKLM:\SOFTWARE\Python\PythonCore'
		If (-not (Test-Path -Path $Root)) { Return }
		Get-ChildItem -Path $Root -ErrorAction SilentlyContinue | ForEach-Object {
			# PEP 514 tags look like 3.13 or 3.13-arm64. Free-threaded tags (3.13t) do not parse and are skipped.
			$Ver = $null
			If ([version]::TryParse(($_.PSChildName -replace '-.*$', ''), [ref]$Ver) -and $Ver -ge $Minimum) {
				$Ip = Get-ItemProperty -Path "$($_.PSPath)\InstallPath" -ErrorAction SilentlyContinue
				# ExecutablePath is optional in PEP 514, so fall back to python.exe in the default value
				$Exe = If ($Ip.ExecutablePath) { $Ip.ExecutablePath } ElseIf ($Ip.'(default)') { Join-Path -Path $Ip.'(default)' -ChildPath 'python.exe' }
				If ($Exe -and (Test-Path -Path $Exe -PathType Leaf)) {
					[pscustomobject]@{ Version = $Ver; Exe = $Exe; Dir = (Split-Path -Path $Exe -Parent) }
				}
			}
		} | Sort-Object -Property Version -Descending | Select-Object -First 1
	}

	Function Add-MachinePath {
		[CmdletBinding(SupportsShouldProcess)]
		Param([Parameter(Mandatory = $true)][string]$Dir)
		$Key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
		# Read the raw value so %SystemRoot% style entries are preserved when writing it back
		$Raw = (Get-Item -Path $Key).GetValue('Path', '', 'DoNotExpandEnvironmentNames')
		$Parts = @($Raw -split ';' | Where-Object { $_ })
		# Compare expanded values so an existing %ProgramFiles%\uv entry is not duplicated as C:\Program Files\uv
		$Target = [Environment]::ExpandEnvironmentVariables($Dir).TrimEnd('\')
		If ($Parts | Where-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -ieq $Target }) {
			Write-Verbose "Already in Machine PATH: $Dir"
			Return $false
		}
		If (-not $PSCmdlet.ShouldProcess($Dir, 'Add to Machine PATH')) { Return $false }
		Set-ItemProperty -Path $Key -Name Path -Value (($Parts + $Dir) -join ';') -Type ExpandString -Confirm:$false -ErrorAction Stop
		If (($env:Path -split ';' | ForEach-Object { $_.TrimEnd('\') }) -notcontains $Target) { $env:Path = "$env:Path;$Dir" }
		Write-Host "Added to Machine PATH: $Dir" -ForegroundColor Green
		Return $true
	}

	Function Install-UvRelease {
		Param([Parameter(Mandatory = $true)][string]$Destination)
		# .NET method failures (network, locked files) are only statement-terminating by default; make them stop the install
		$ErrorActionPreference = 'Stop'
		# Use the native OS architecture; $env:PROCESSOR_ARCHITECTURE reports AMD64 inside x64 emulation on ARM64
		$NativeArch = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE).PROCESSOR_ARCHITECTURE
		$Triple = Switch ($NativeArch) { 'AMD64' {'x86_64'} 'ARM64' {'aarch64'} 'x86' {'i686'} Default {$null} }
		If (-not $Triple) { Throw "Unsupported processor architecture for uv: $NativeArch" }
		$Asset = "uv-$Triple-pc-windows-msvc.zip"

		# Resolve the latest tag first so the zip and its checksum come from the same release
		$Request = [System.Net.WebRequest]::Create('https://github.com/astral-sh/uv/releases/latest')
		$Response = $Request.GetResponse()
		Try { $Tag = $Response.ResponseUri.Segments[-1] } Finally { $Response.Dispose() }
		If ($Tag -notmatch '^\d+\.\d+\.\d+$') { Throw "Unexpected uv release tag: $Tag" }
		$BaseUrl = "https://github.com/astral-sh/uv/releases/download/$Tag"

		$TempFolder = Join-Path -Path $env:TEMP -ChildPath ('UvInstall_' + [guid]::NewGuid().ToString('N'))
		$null = New-Item -Path $TempFolder -ItemType Directory -Force -Confirm:$false
		$OldProgressPreference = $ProgressPreference
		$ProgressPreference = 'SilentlyContinue'
		Try {
			$ZipPath = Join-Path -Path $TempFolder -ChildPath $Asset
			$ShaPath = "$ZipPath.sha256"
			Write-Host "Downloading uv $Tag ($Asset)" -ForegroundColor Cyan
			Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ZipPath -UseBasicParsing -ErrorAction Stop
			Invoke-WebRequest -Uri "$BaseUrl/$Asset.sha256" -OutFile $ShaPath -UseBasicParsing -ErrorAction Stop

			If ((Get-Content -Path $ShaPath -Raw) -notmatch '^\s*([0-9a-fA-F]{64})\b') { Throw "Could not read the SHA256 checksum for $Asset" }
			$Expected = $Matches[1]
			$Actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash
			If ($Actual -ne $Expected) { Throw "SHA256 mismatch for $Asset. Expected $Expected, got $Actual" }
			Write-Verbose "SHA256 verified for ${Asset}: $Actual"

			Add-Type -AssemblyName System.IO.Compression.FileSystem
			$Zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
			Try {
				$null = New-Item -Path $Destination -ItemType Directory -Force -Confirm:$false
				ForEach ($Bin in 'uv.exe', 'uvx.exe', 'uvw.exe') {
					# Match on the file name only and write to a fixed path, so zip entry paths cannot escape $Destination
					$Entry = $Zip.Entries | Where-Object { $_.Name -ieq $Bin } | Select-Object -First 1
					If (-not $Entry) {
						If ($Bin -eq 'uv.exe') { Throw "uv.exe was not found in $Asset" }
						Write-Verbose "$Bin was not found in $Asset, skipping it."
						Continue
					}
					Try {
						[System.IO.Compression.ZipFileExtensions]::ExtractToFile($Entry, (Join-Path -Path $Destination -ChildPath $Bin), $true)
					} Catch {
						Throw "Could not write $Bin to $Destination. Close anything running uv or uvx (such as Claude Desktop) and try again. $($_.Exception.Message)"
					}
					Write-Verbose "Extracted $Bin to $Destination"
				}
			} Finally {
				$Zip.Dispose()
			}
		} Finally {
			$ProgressPreference = $OldProgressPreference
			Remove-Item -Path $TempFolder -Recurse -Force -Confirm:$false -ErrorAction SilentlyContinue
		}
	}

	$Principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
	If (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
		Throw 'Run this from an elevated PowerShell session.'
	}
	# Some RMM agents launch 32-bit PowerShell, which sees the 32-bit registry and Program Files (x86)
	If ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
		Throw "Run this from 64-bit PowerShell. From a 32-bit host, use $env:SystemRoot\sysnative\WindowsPowerShell\v1.0\powershell.exe"
	}
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
	$PathChanged = $false

	# ---- Python (machine-wide) ----
	$Py = Get-MachinePython -Minimum $MinPython
	If ($Py) {
		Write-Host "Python $($Py.Version) already installed machine-wide: $($Py.Dir)" -ForegroundColor Green
	} ElseIf ($PSCmdlet.ShouldProcess($PythonId, 'winget install (scope machine)')) {
		$WinGet = Get-WinGetPath
		$IsSystem = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18'
		If (-not $WinGet -and -not $IsSystem -and (Get-Command -Name Install-WinGet -ErrorAction SilentlyContinue)) {
			Write-Host 'winget not found, trying Install-WinGet...' -ForegroundColor Yellow
			Install-WinGet
			$WinGet = Get-WinGetPath
		}
		If (-not $WinGet) { Throw 'winget is not available. Run Install-WinGet as a logged-on administrator first.' }

		Write-Host "Installing $PythonId for all users..." -ForegroundColor Cyan
		& $WinGet install --id $PythonId --exact --source winget --scope machine --silent --accept-package-agreements --accept-source-agreements --disable-interactivity | Out-Host
		# -1978335189 (0x8A15002B) = no applicable update, -1978335135 (0x8A150061) = package already installed
		If ($LASTEXITCODE -notin 0, -1978335189, -1978335135) { Throw "winget exited with code $LASTEXITCODE" }

		$Py = Get-MachinePython -Minimum $MinPython
		If (-not $Py) {
			Throw "Python $MinPython or newer was not found in HKLM after the install. If winget reported it as already installed, it may be a per-user install."
		}
		Write-Host "Python $($Py.Version) installed: $($Py.Dir)" -ForegroundColor Green
	}
	If ($Py) {
		# The winget manifest passes PrependPath=1, but verify rather than assume
		If (Add-MachinePath -Dir $Py.Dir) { $PathChanged = $true }
		If (Add-MachinePath -Dir (Join-Path -Path $Py.Dir -ChildPath 'Scripts')) { $PathChanged = $true }
	}

	# ---- uv (machine-wide) ----
	$UvExe = Join-Path -Path $UvDir -ChildPath 'uv.exe'
	If ((Test-Path -Path $UvExe) -and -not $Force) {
		Write-Host "uv already installed: $UvExe (use -Force to update)" -ForegroundColor Green
	} ElseIf ($PSCmdlet.ShouldProcess($UvDir, 'Install uv from the latest GitHub release')) {
		Install-UvRelease -Destination $UvDir
		If (-not (Test-Path -Path $UvExe)) { Throw "uv.exe was not found in $UvDir after the install." }
		Write-Host "uv installed: $UvExe" -ForegroundColor Green
	}
	If (Test-Path -Path $UvExe) {
		If (Add-MachinePath -Dir $UvDir) { $PathChanged = $true }
	}

	# ---- Verify ----
	$PyVer = If ($Py) { & $Py.Exe --version } Else { $null }
	$UvVer = If (Test-Path -Path $UvExe) { & $UvExe --version } Else { $null }
	If ($PathChanged) {
		Write-Host 'Machine PATH changed. Users must sign out and back in (or restart Claude Desktop from a fresh session) to pick it up.' -ForegroundColor Yellow
	}
	[pscustomobject]@{
		Python      = "$PyVer"
		PythonPath  = If ($Py) { $Py.Exe } Else { $null }
		Uv          = "$UvVer"
		UvPath      = If (Test-Path -Path $UvExe) { $UvExe } Else { $null }
		PathChanged = $PathChanged
	}
}

Function Install-WinGet {
	<#
	.SYNOPSIS
		Installs or updates winget (App Installer) and the framework packages it depends on.
	.DESCRIPTION
		Looks up the latest winget-cli release on GitHub and reads its
		DesktopAppInstaller_Dependencies.json to learn which framework packages that
		release requires (as of v1.29: Microsoft.VCLibs.140.00,
		Microsoft.VCLibs.140.00.UWPDesktop and Microsoft.WindowsAppRuntime.1.8).
		Any dependency that is missing or older than required is installed from the
		release's DesktopAppInstaller_Dependencies.zip for the native OS architecture,
		then the App Installer msixbundle is installed.
		When run elevated, App Installer is also provisioned for all users with the
		release's license file. This is required on Windows Server and LTSC, where
		there is no Store license and winget otherwise fails with
		"No applicable app licenses found".
		App Installer is a per-user AppX package, so this must run as the logged-on
		desktop user. It cannot run as SYSTEM.
	.PARAMETER Force
		Reinstall the latest winget even if the installed version is already current.
	.EXAMPLE
		Install-WinGet
		Installs winget if missing, or updates it if older than the latest GitHub release.
	.EXAMPLE
		Install-WinGet -Force -Verbose
		Reinstalls the latest winget and any missing dependencies with detailed logging.
	.LINK
		https://github.com/microsoft/winget-cli
	.LINK
		https://learn.microsoft.com/en-us/windows/package-manager/winget/
	#>
	[CmdletBinding()]
	Param(
		[switch]$Force
	)

	Function Resolve-WinGetExe {
		Param([string]$WindowsApps)
		$Path = Join-Path -Path $WindowsApps -ChildPath 'winget.exe'
		If (Test-Path -Path $Path) { Return $Path }
		(Get-Command -Name winget -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
	}

	Function Get-InstalledWinGetVersion {
		Param([string]$WinGetExe)
		If (-not $WinGetExe) { Return }
		Try {
			$Output = & $WinGetExe --version 2>$null
			If ("$Output" -match '(\d+\.\d+\.\d+)') { [version]$Matches[1] }
		} Catch {
			Write-Verbose "Unable to run winget: $($_.Exception.Message)"
		}
	}

	Function Save-WinGetAsset {
		Param([string]$Url, [string]$Folder)
		$FileName = $Url.Split('/')[-1]
		$Path = Join-Path -Path $Folder -ChildPath $FileName
		Write-Host "Downloading $Url"
		If (Get-Command -Name Get-FileDownload -ErrorAction SilentlyContinue) {
			$null = Get-FileDownload -URL $Url -SaveToFolder $Folder -FileName $FileName
		} Else {
			Invoke-WebRequest -Uri $Url -OutFile $Path -UseBasicParsing -ErrorAction Stop
		}
		If (-not (Test-Path -Path $Path)) { Throw "Download failed: $Url" }
		$Path
	}

	Function Get-WinGetLicenseUrl {
		Param([string]$ReleaseUrl, [string]$Tag)
		# The license file name contains a GUID that changes every release, so look it up
		Try {
			$Release = Invoke-RestMethod -Uri "https://api.github.com/repos/microsoft/winget-cli/releases/tags/$Tag" -UseBasicParsing -ErrorAction Stop
			$Name = ($Release.assets | Where-Object { $_.name -match '^[0-9a-fA-F]{32}_License1\.xml$' } | Select-Object -First 1).name
		} Catch {
			Write-Verbose "GitHub API lookup of the license file failed: $($_.Exception.Message)"
		}
		If (-not $Name) {
			Try {
				$Html = (Invoke-WebRequest -Uri "https://github.com/microsoft/winget-cli/releases/expanded_assets/$Tag" -UseBasicParsing -ErrorAction Stop).Content
				If ($Html -match '([0-9a-fA-F]{32}_License1\.xml)') { $Name = $Matches[1] }
			} Catch {
				Write-Verbose "GitHub release page lookup of the license file failed: $($_.Exception.Message)"
			}
		}
		If ($Name) { "$ReleaseUrl/$Name" }
	}

	# App Installer is a per-user AppX package, so it must be registered by the logged-on desktop user
	$Identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
	If ($Identity.User.Value -eq 'S-1-5-18') {
		Write-Error "Due to the AppX nature of WinGet, you cannot install it as the SYSTEM user. Run this as the logged-on user."
		Return
	}
	# GetOwnerSid does not need elevation for the caller's own processes (Get-Process -IncludeUserName does)
	$ExplorerOwnerSids = ForEach ($Explorer in @(Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue)) {
		$Owner = Invoke-CimMethod -InputObject $Explorer -MethodName GetOwnerSid -ErrorAction SilentlyContinue
		If ($Owner.ReturnValue -eq 0) { $Owner.Sid }
	}
	If (@($ExplorerOwnerSids) -notcontains $Identity.User.Value) {
		Write-Error "Due to the AppX nature of WinGet, you cannot install it as a user ($($Identity.Name)) that is not logged in to the desktop."
		Return
	}

	If ([Environment]::OSVersion.Version.Build -lt 17763) {
		Write-Error "WinGet requires Windows 10 1809 (build 17763) or later."
		Return
	}

	# Use the native OS architecture; $env:PROCESSOR_ARCHITECTURE reports AMD64 inside x64 emulation on ARM64
	$NativeArch = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE).PROCESSOR_ARCHITECTURE
	$Arch = Switch ($NativeArch) { 'AMD64' {'x64'} 'ARM64' {'arm64'} 'x86' {'x86'} Default {$null} }
	If (-not $Arch) {
		Write-Error "Unsupported processor architecture: $NativeArch"
		Return
	}

	$IsAdmin = ([System.Security.Principal.WindowsPrincipal]$Identity).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)

	If ($PSVersionTable.PSEdition -eq 'Core') {
		# The Appx module fails to load natively in some PowerShell 7 releases; use the Windows PowerShell compatibility session
		Import-Module -Name Appx -UseWindowsPowerShell -WarningAction SilentlyContinue
		If ($IsAdmin) { Import-Module -Name Dism -UseWindowsPowerShell -WarningAction SilentlyContinue }
	}

	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072

	Write-Host -ForegroundColor Cyan "Checking the latest WinGet release on GitHub"
	Try {
		$Request = [System.Net.WebRequest]::Create('https://github.com/microsoft/winget-cli/releases/latest')
		$Response = $Request.GetResponse()
		Try { $Tag = $Response.ResponseUri.Segments[-1] } Finally { $Response.Dispose() }
	} Catch {
		Write-Error "Unable to determine the latest WinGet release: $($_.Exception.Message)"
		Return
	}
	If ($Tag -notmatch '^v(\d+\.\d+\.\d+)$') {
		Write-Error "Unexpected WinGet release tag: $Tag"
		Return
	}
	$LatestVersion = [version]$Matches[1]
	$ReleaseUrl = "https://github.com/microsoft/winget-cli/releases/download/$Tag"

	$WindowsApps = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Microsoft\WindowsApps'
	$WinGetExe = Resolve-WinGetExe -WindowsApps $WindowsApps
	$InstalledVersion = Get-InstalledWinGetVersion -WinGetExe $WinGetExe

	If ($InstalledVersion -and $InstalledVersion -ge $LatestVersion -and -not $Force) {
		Write-Host -ForegroundColor Green "WinGet $InstalledVersion is installed and up to date."
		& $WinGetExe source update | Out-Host
		Return
	} ElseIf ($InstalledVersion) {
		Write-Host -ForegroundColor Yellow "WinGet $InstalledVersion is installed. Installing $LatestVersion."
	} Else {
		Write-Host -ForegroundColor Yellow "WinGet is not installed. Installing $LatestVersion."
	}

	$TempFolder = Join-Path -Path $env:TEMP -ChildPath ('WinGetInstall_' + [guid]::NewGuid().ToString('N'))
	$null = New-Item -Path $TempFolder -ItemType Directory -Force
	$OldProgressPreference = $ProgressPreference
	$ProgressPreference = 'SilentlyContinue'
	Try {
		# The release publishes the exact framework packages it needs, so read them instead of hardcoding
		$DepJson = Save-WinGetAsset -Url "$ReleaseUrl/DesktopAppInstaller_Dependencies.json" -Folder $TempFolder
		$Dependencies = @((Get-Content -Path $DepJson -Raw | ConvertFrom-Json).Dependencies)
		If ($Dependencies.Count -eq 0) { Throw "DesktopAppInstaller_Dependencies.json did not list any dependencies." }

		Write-Host -ForegroundColor Cyan "Checking dependencies for $Arch"
		$Missing = @(ForEach ($Dep in $Dependencies) {
			$Present = Get-AppxPackage -Name $Dep.Name | Where-Object { "$($_.Architecture)" -eq $Arch -and [version]"$($_.Version)" -ge [version]$Dep.Version }
			If ($Present) {
				Write-Verbose "$($Dep.Name) $($Dep.Version) ($Arch) is already installed."
			} Else {
				Write-Host -ForegroundColor Yellow "Missing dependency: $($Dep.Name) $($Dep.Version) ($Arch)"
				$Dep
			}
		})

		$DepPaths = @()
		If ($Missing.Count -gt 0) {
			$DepZip = Save-WinGetAsset -Url "$ReleaseUrl/DesktopAppInstaller_Dependencies.zip" -Folder $TempFolder
			Add-Type -AssemblyName System.IO.Compression.FileSystem
			$Zip = [System.IO.Compression.ZipFile]::OpenRead($DepZip)
			Try {
				ForEach ($Dep in $Missing) {
					$Entry = $Zip.Entries | Where-Object { $_.FullName -like "$Arch/$($Dep.Name)_*.appx" } | Select-Object -First 1
					If (-not $Entry) { Throw "$($Dep.Name) for $Arch was not found in DesktopAppInstaller_Dependencies.zip" }
					$AppxPath = Join-Path -Path $TempFolder -ChildPath $Entry.Name
					[System.IO.Compression.ZipFileExtensions]::ExtractToFile($Entry, $AppxPath, $true)
					Write-Host "Installing $($Entry.Name)"
					Add-AppxPackage -Path $AppxPath -ErrorAction Stop
					$DepPaths += $AppxPath
				}
			} Finally {
				$Zip.Dispose()
			}
		}

		$Bundle = Save-WinGetAsset -Url "$ReleaseUrl/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle" -Folder $TempFolder

		# Without a Store license (Windows Server, LTSC) winget fails with "No applicable app licenses found".
		# Provisioning with the release's license file fixes that and makes winget available to all users.
		If ($IsAdmin) {
			$LicenseUrl = Get-WinGetLicenseUrl -ReleaseUrl $ReleaseUrl -Tag $Tag
			If ($LicenseUrl) {
				$License = Save-WinGetAsset -Url $LicenseUrl -Folder $TempFolder
				Write-Host "Provisioning App Installer (WinGet $Tag) with its license for all users"
				$ProvisionParams = @{ Online = $true; PackagePath = $Bundle; LicensePath = $License; ErrorAction = 'Stop' }
				If ($DepPaths.Count -gt 0) { $ProvisionParams.DependencyPackagePath = $DepPaths }
				Try {
					$null = Add-AppxProvisionedPackage @ProvisionParams
				} Catch {
					Write-Host -ForegroundColor Yellow "Provisioning failed, continuing with a per-user install: $($_.Exception.Message)"
				}
			} Else {
				Write-Host -ForegroundColor Yellow "Could not find the license file for $Tag. Continuing with a per-user install."
			}
		} Else {
			Write-Verbose "Not elevated, so App Installer will not be provisioned with its license file."
		}

		Write-Host "Installing App Installer (WinGet $Tag) for $($Identity.Name)"
		Add-AppxPackage -Path $Bundle -ForceApplicationShutdown -ErrorAction Stop
	} Catch {
		Write-Host -ForegroundColor Red "WinGet installation failed: $($_.Exception.Message)"
		Write-Error $_
		Return
	} Finally {
		$ProgressPreference = $OldProgressPreference
		Remove-Item -Path $TempFolder -Recurse -Force -ErrorAction SilentlyContinue
	}

	# A first-time install may not have WindowsApps on this session's PATH yet
	If (($env:Path -split ';') -notcontains $WindowsApps) { $env:Path = "$env:Path;$WindowsApps" }

	$WinGetExe = Resolve-WinGetExe -WindowsApps $WindowsApps
	$NewVersion = Get-InstalledWinGetVersion -WinGetExe $WinGetExe
	If ($NewVersion -and $NewVersion -ge $LatestVersion) {
		Write-Host -ForegroundColor Green "WinGet $NewVersion installed successfully."
		& $WinGetExe source update | Out-Host
	} Else {
		If (-not $IsAdmin) {
			Write-Host -ForegroundColor Yellow "If winget reports 'No applicable app licenses found' (common on Windows Server and LTSC), run Install-WinGet from an elevated PowerShell so it can provision the license."
		}
		Write-Error "WinGet did not install successfully. Detected version: $(If ($NewVersion) {$NewVersion} Else {'none'})"
	}
}

Function Invoke-WinGetInstall {
	<#
	.SYNOPSIS
		Run winget install or upgrade with Maule's standard hardened arg set.
	.DESCRIPTION
		Wraps winget install/upgrade with the refined arg set used across this
		repo: --exact, --silent, --source winget, --accept-package-agreements,
		--accept-source-agreements, --disable-interactivity. Modeled after
		UniGetUI's install arguments.
	.PARAMETER Id
		Winget package ID (e.g., 'Microsoft.Edge').
	.PARAMETER Command
		Either 'install' or 'upgrade'. Default: install.
	.EXAMPLE
		Invoke-WinGetInstall -Id Microsoft.Edge
	.EXAMPLE
		Invoke-WinGetInstall -Id Dell.CommandUpdate -Command upgrade
	#>
	[CmdletBinding()]
	Param(
		[Parameter(Mandatory = $true)][string]$Id,
		[ValidateSet('install', 'upgrade')][string]$Command = 'install'
	)
	& winget $Command --id $Id -e -h --accept-package-agreements --accept-source-agreements --source winget --disable-interactivity
}

Function Install-WinGetApps {
	If (-not (Get-Command -Name "winget" -ErrorAction SilentlyContinue)) {Install-Winget}
	winget source update
	$Apps = '7zip.7zip', 'Google.Chrome', 'Mozilla.FirefoxESR', 'Zoom.Zoom', 'Notepad++.Notepad++', 'Adobe.AdobeAcrobatReaderDC', 'VideoLAN.VLC', 'Microsoft.PowerShell'
	ForEach ($Id in $Apps) {
		Invoke-WinGetInstall -Id $Id
	}
}

Function Install-WinRepairToolbox {
	Write-Host "Downloading Windows Repair Toolbox"
		$URL = 'https://windows-repair-toolbox.com/files/Windows_Repair_Toolbox.zip'
		$DLFolder = $ITFolder + '\Windows_Repair_Toolbox'
		$DLFilePath = $DLFolder + '\Windows_Repair_Toolbox.zip'
		$null = (New-Item -ItemType Directory -Force -Path $DLFolder)
		Invoke-ValidatedDownload -Uri $URL -OutFile $DLFilePath
	Write-Host "Expanding Windows Repair Toolbox"
		Expand-Archive -Path $DLFilePath -DestinationPath $DLFolder -Force
	<#Write-Host "Downloading Windows Repair Toolbox Customizations"
		$URL = 'https://files.mauletech.com/Software/Windows_Repair_Toolbox_Custom.zip?dl'
		$CustomizationFilePath = $DLFolder + '\Windows_Repair_Toolbox_Custom.zip'
		$null = (New-Item -ItemType Directory -Force -Path $DLFolder)
		(New-Object System.Net.WebClient).DownloadFile($url, $CustomizationFilePath)
	Write-Host "Customizing Windows Repair Toolbox"
		Expand-Archive -Path $CustomizationFilePath -DestinationPath $DLFolder -Force#>
	Write-Host "Cleaning up downloaded files"
	Remove-Item -Path $DLFilePath -Force
	#Remove-Item -Path $CustomizationFilePath -Force
	"& $($DLFolder + '\Windows_Repair_Toolbox.exe')" | Clip
	Write-Host "The command to launch Windows Repair Toolbox has been put in your clipboard."
}

Function Install-Croc {
    <#
    .SYNOPSIS
        Installs croc file transfer utility using the first available package manager.
    .DESCRIPTION
        Tries installation methods in order: winget, Start-PSWinget, chocolatey, scoop.
        Returns the path to the croc executable on success, or throws on failure.
    .EXAMPLE
        Install-Croc
        Installs croc and returns the path to the executable.
    .NOTES
        Some fallback methods require the MauleTech PWSH loader:
        irm https://raw.githubusercontent.com/MauleTech/PWSH/refs/heads/main/LoadFunctions.txt | iex
    #>
    [CmdletBinding()]
    param()

    $existing = Find-CrocExe
    if ($existing) {
        Write-Host "croc is already installed at: $existing" -ForegroundColor Green
        return $existing
    }

    # --- Method 1: winget ---
    $isSystem = ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name -match 'SYSTEM$')
    if (-not $isSystem -and (Get-Command winget -ErrorAction SilentlyContinue)) {
        Write-Host "Attempting install via winget..." -ForegroundColor Cyan
        try {
            $null = Invoke-WinGetInstall -Id schollz.croc 2>&1
            $found = Find-CrocExe
            if ($found) {
                Write-Host "croc installed via winget at: $found" -ForegroundColor Green
                return $found
            }
        } catch {
            Write-Warning "winget install failed: $_"
        }
    }

    # --- Method 2: Start-PSWinget (works as SYSTEM or when winget isn't in PATH) ---
    if (Get-Command Start-PSWinget -ErrorAction SilentlyContinue) {
        Write-Host "Attempting install via Start-PSWinget..." -ForegroundColor Cyan
        try {
            $null = Start-PSWinget -Command 'Install-WinGetPackage "schollz.croc"' 2>&1
            $found = Find-CrocExe
            if ($found) {
                Write-Host "croc installed via Start-PSWinget at: $found" -ForegroundColor Green
                return $found
            }
        } catch {
            Write-Warning "Start-PSWinget install failed: $_"
        }
    }

    # --- Method 3: Chocolatey ---
    if (-not (Get-Command choco -ErrorAction SilentlyContinue)) {
        if (Get-Command Install-Choco -ErrorAction SilentlyContinue) {
            Write-Host "Installing Chocolatey via Install-Choco..." -ForegroundColor Cyan
            try { $null = Install-Choco 2>&1 } catch { Write-Warning "Install-Choco failed: $_" }
        }
    }
    if (Get-Command choco -ErrorAction SilentlyContinue) {
        Write-Host "Attempting install via Chocolatey..." -ForegroundColor Cyan
        try {
            $null = choco install croc -y 2>&1
            $found = Find-CrocExe
            if ($found) {
                Write-Host "croc installed via Chocolatey at: $found" -ForegroundColor Green
                return $found
            }
        } catch {
            Write-Warning "Chocolatey install failed: $_"
        }
    }

    # --- Method 4: Scoop ---
    if (-not (Get-Command scoop -ErrorAction SilentlyContinue)) {
        Write-Host "Installing Scoop..." -ForegroundColor Cyan
        try {
            Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser -Force -ErrorAction SilentlyContinue
            $null = Invoke-RestMethod -Uri https://get.scoop.sh | Invoke-Expression 2>&1
        } catch {
            Write-Warning "Scoop installation failed: $_"
        }
    }
    if (Get-Command scoop -ErrorAction SilentlyContinue) {
        Write-Host "Attempting install via Scoop..." -ForegroundColor Cyan
        try {
            $null = scoop install croc 2>&1
            $found = Find-CrocExe
            if ($found) {
                Write-Host "croc installed via Scoop at: $found" -ForegroundColor Green
                return $found
            }
        } catch {
            Write-Warning "Scoop install failed: $_"
        }
    }

    throw "Failed to install croc via any available method. Please install manually from https://github.com/schollz/croc/releases"
}

# SIG # Begin signature block
# MIIoCgYJKoZIhvcNAQcCoIIn+zCCJ/cCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCA2fP5rcUJUDyBx
# t6MczbSTAPbzPbvSIxoEnTi+l2voXqCCIRYwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# IFi0vW4zyM+UT3KR64C+S6GMH4kBEVpNABMfRan7kZi/MA0GCSqGSIb3DQEBAQUA
# BIICAGmHZpumS/xJzIc3Cu24ixFG7uw5zM4txy9X3KR/C3m7c1+aeyB83i9GQ0L3
# ZurewRnf+dm1NPSs5qz0OI9L6p30xFLrrpGFHkEMvDdv547Y15/UsXo05FH1Pa1r
# 6bYq1k3P4UtFh5lBsJI9WdlG/zuGYB+PFFYS+51jSKQOHouTY+Rl8gPQwb4rAYAo
# XI2lazLyEyUHDxKzrhVmMxBRCtAYdsUGvlxEnEH75vAJnGJ1HFD71aazYUxIUWPT
# /FQ6WowDWwB8m3k+VcXuIG8vLEHv/+u/x7aH0SV/xQE/M70WILc4J97iOb21+UDT
# Z6bQ/XPmWv8BGUk20c4ZfZtb76V3NvpVmusU8qDHcuLAlKayy9bV+9En83NbqYog
# C3p2r/SBUTzFTg5tZ7cuXKiD++qwtLA40/bMyEXWMSx9+f4HvGibw/zmHZCJ+Wr1
# cpDnMqzUZVqHp+Q7FHW2KVS4CKP6Q51h3JW8+lDiWxp5F5bkoUkI3ZUdKxIsOzA1
# ZTNj4CEzIZKj7yftjeK48W4erpbw8ORPTkC0C+d37h0rhAsLkoSW2UkXbxH/kMiL
# lEMEHTJr9pf3bMs5ZjezLavelYCBG1IBFaL2d3nR+CzsrBZIjoz8wbl1PzTS8SBc
# hXTsfV9UeOEn4qDwPUsFbMiIXL4eV+Xl8HPap6eOKKv7W7tdoYIDJjCCAyIGCSqG
# SIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRp
# Z2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVT
# dGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIY
# NTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJ
# KoZIhvcNAQkFMQ8XDTI2MTIyNDIxMTA1NFowLwYJKoZIhvcNAQkEMSIEIBjmisGR
# km2CvHmADvkx5XhWYYsMSFxDnaLBvhCc0e/WMA0GCSqGSIb3DQEBAQUABIICAAII
# D5UgzG2dGpUDWwHogOSPC/Eozi6ij6CgrqUzFZLNNXJ2UWSKkGetbH8HH8M7YY9x
# dC1htjcnQdL/amM7n0yi4h+fBxiL1Ia0/NivjgBgIrgVJkk9PMmEn2szEkw++tVR
# V0Z5ljrDsE2PO7iItmLZmh7WHqOUX4eG1FnPZsleC66uFXkTYyYwwGybBQ8nYx/3
# 68D0qGoqIDzmoaJccQJUdf89jOXkNfNiQeREx+0R8fPB3WluBTSnEoUCvj/1FFbS
# tk2ZRZCirs8lOrKBQClz6lsPLbupCQ68iNTdQ88jQKFPDUciIHmK3rspuUHMjcjX
# qDd+xuHV3yC4DtltNdrIfU3eNsCOEzs257+Ww9oGddg2PxRUko9TnA3LJqgkRRa7
# 655wLQGpaAqThZ+gf+n1rxDWajNoAoPpk8bRJjZ5Q/lUopCvzEVxyvB6cUV9FbLU
# Q+g8H0VITtdcgrZcnkSreNpPtDQtonhXS6GBmxTOs5/8dOXPCG4Qil1DpewlEKmK
# +5QMa4j7yIcGBmXLgxy+caaDltr8MHoP/MTOrM6OzxFAOM7KCwhLhkbg+zeX1yY2
# +dwfkU6yTFtHUfSmcf0PD4unMVobblS/ZVhZPhBO2zQaxECVmS0kSMeDbvmpeRzn
# hc2rI4yV1mQmBxvdYk4J01Po20k2f4gKfq05tY8A
# SIG # End signature block
