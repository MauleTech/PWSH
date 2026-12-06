Function Add-ChromeShortcut{
	param
	(
		[Parameter(Mandatory=$true)]
		[string]$Label,

		[Parameter(Mandatory=$true)]
		[string]$Url
	)

	If (Test-Path -Path 'C:\Program Files\Google\Chrome\Application\chrome.exe') {
		$TargetFile = "C:\Program Files\Google\Chrome\Application\chrome.exe"
	} ElseIf (Test-Path -Path 'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe') {
		$TargetFile = "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
	} Else {
		Write-Host "Google Chrome was not found. Please install manually or with Chocolatey:"
		Write-Host "   Install-Choco"
		Write-Host "   choco install GoogleChrome"
	}

	If ($TargetFile) {
		$ShortcutFile = "$env:Public\Desktop\" + $Label + ".lnk"
		$WScriptShell = New-Object -ComObject WScript.Shell
		$Shortcut = $WScriptShell.CreateShortcut($ShortcutFile)
		$Shortcut.TargetPath = $TargetFile
		$Shortcut.Arguments = $Url
		$Shortcut.Save()
	}
	<#
	.SYNOPSIS
		Creates a Google Chrome Shortcut on the "All Users" Desktop.
		If Google Chrome is not found, prompts to install the program using Chocolatey.
	.PARAMETER Label
		The file name of the shortcut; ".lnk" is automatically appended.
	.PARAMETER Url
		The full URL that the shortcut intends to open: "https://www.google.com/"
	.EXAMPLE
		Add-ChromeShortcut -Label "Github PWSH" -Url "https://github.com/MauleTech/PWSH/"
	#>
}

Function Add-EdgeShortcut{
	param
	(
		[Parameter(Mandatory=$true)]
		[string]$Label,

		[Parameter(Mandatory=$true)]
		[string]$Url
	)

	If (Test-Path -Path 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe') {
		$TargetFile = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
	} ElseIf (Test-Path -Path 'C:\Program Files\Microsoft\Edge\Application\msedge.exe') {
		$TargetFile = "C:\Program Files\Microsoft\Edge\Application\msedge.exe"
	} Else {
		Write-Host "Microsoft Edge was not found. Please install manually or with Chocolatey:"
		Write-Host "   Install-Choco"
		Write-Host "   choco install microsoft-edge"
	}

	If ($TargetFile) {
		$ShortcutFile = "$env:Public\Desktop\" + $Label + ".lnk"
		$WScriptShell = New-Object -ComObject WScript.Shell
		$Shortcut = $WScriptShell.CreateShortcut($ShortcutFile)
		$Shortcut.TargetPath = $TargetFile
		$Shortcut.Arguments = $Url
		$Shortcut.Save()
	}
	<#
	.SYNOPSIS
		Creates a Microsoft Edge Shortcut on the "All Users" Desktop.
		If Microsoft Edge is not found, prompts to install the program using Chocolatey.
	.PARAMETER Label
		The file name of the shortcut; ".lnk" is automatically appended.
	.PARAMETER Url
		The full URL that the shortcut intends to open: "https://www.google.com/"
	.EXAMPLE
		Add-EdgeShortcut -Label "Github PWSH" -Url "https://github.com/MauleTech/PWSH/"
	#>
}

Function Add-FileFolderShortcut {
	param
	(
		[Parameter(Mandatory=$true)]
		[string]$SourceLnk,

		[Parameter(Mandatory=$true)]
		[string]$DestinationPath,

		[Parameter(Mandatory=$false)]
		[string]$StartIn
	)

	$WshShell = New-Object -comObject WScript.Shell
	$Shortcut = $WshShell.CreateShortcut($SourceLnk)
	$Shortcut.TargetPath = $DestinationPath
	If ($StartIn) {$Shortcut.WorkingDirectory = $StartIn}
	$Shortcut.Save()

	<#
	.SYNOPSIS
		Creates a shortcut to a file or folder.
	.PARAMETER SourceLnk
		The file name of the shortcut. Must end with ".lnk"
	.PARAMETER DestinationPath
		What the shortcut is pointing to. "$ITFolder\RyanIsAwesome.txt"
	.EXAMPLE
		Add-FileFolderShortcut -SourceLnk "$env:Public\Desktop\IT Folder.lnk" -DestinationPath "$ITFolder"
		This example puts a shortcut on the desktop called "IT Folder" and points to $ITFolder.
	.EXAMPLE
		Add-FileFolderShortcut -SourceLnk "$env:Public\Desktop\ProLaw.lnk" -DestinationPath "\\rradb.robles.law\ProLaw\ProLaw.exe" -StartIn "\\rradb.robles.law\ProLaw"
		This example puts a shortcut on the desktop called ProLaw and with the working directory filled out.
	#>
}

Function Add-IEShortcut {
	param
	(
		[Parameter(Mandatory=$true)]
		[string]$Label,

		[Parameter(Mandatory=$true)]
		[string]$Url
	)

	$TargetFile = "C:\Program Files\Internet Explorer\iexplore.exe"
	$ShortcutFile = "$env:Public\Desktop\" + $Label + ".lnk"
	$WScriptShell = New-Object -ComObject WScript.Shell
	$Shortcut = $WScriptShell.CreateShortcut($ShortcutFile)
	$Shortcut.TargetPath = $TargetFile
	$Shortcut.Arguments = $Url
	$Shortcut.Save()

	<#
	.SYNOPSIS
		Creates an Internet Explorer Shortcut on the "All Users" Desktop.
	.PARAMETER Label
		The file name of the shortcut; ".lnk" is automatically appended.
	.PARAMETER Url
		The full URL that the shortcut intends to open: "https://www.google.com/"
	.EXAMPLE
		Add-ChromeShortcut -Label "Github PWSH" -Url "https://github.com/MauleTech/PWSH/"
	#>

}

Function Add-PathEntry {
	<#
	.SYNOPSIS
		Adds a folder to the system or user PATH without breaking existing entries.
	.DESCRIPTION
		Reads PATH straight from the registry without expanding it, so entries such as
		%SystemRoot%\system32 keep their variables, and writes it back as REG_EXPAND_SZ.
		[Environment]::GetEnvironmentVariable('Path', 'Machine') returns the expanded text,
		and writing that back replaces every %VARIABLE% with a fixed path for good.

		The folder is not added again if PATH already has it (compared case-insensitively,
		ignoring a trailing backslash, with variables expanded). Empty entries are dropped.
		Running programs are notified, and the current session's PATH is updated too.
	.PARAMETER Path
		Folder to add. Must not contain a semicolon.
	.PARAMETER Scope
		Machine (default, needs admin) or User.
	.EXAMPLE
		Add-PathEntry -Path 'C:\IT\ClaudeCode'
	.EXAMPLE
		Add-PathEntry -Path "$env:USERPROFILE\bin" -Scope User
	.OUTPUTS
		System.Boolean. $true if PATH was changed, $false if the folder was already there.
	#>
	[CmdletBinding(SupportsShouldProcess = $true)]
	[OutputType([bool])]
	param(
		[Parameter(Mandatory = $true)]
		[ValidateNotNullOrEmpty()]
		[string]$Path,
		[ValidateSet('Machine', 'User')]
		[string]$Scope = 'Machine'
	)

	if ($Path.Contains(';')) { throw "A PATH entry cannot contain ';': $Path" }
	$Target = [Environment]::ExpandEnvironmentVariables($Path).TrimEnd('\')

	if ($Scope -eq 'Machine') {
		$Key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
	} else {
		$Key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
	}
	if (-not $Key) { throw "Could not open the $Scope environment key in the registry for writing." }

	$Changed = $false
	$Present = $false
	try {
		$Raw = [string]$Key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
		$Entries = @($Raw -split ';' | Where-Object { $_.Trim() -ne '' })
		$Existing = @($Entries | Where-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -eq $Target })
		if ($Existing.Count -gt 0) {
			Write-Verbose "$Path is already in the $Scope PATH."
			$Present = $true
		} elseif ($PSCmdlet.ShouldProcess("$Scope PATH", "Add $Path")) {
			$Key.SetValue('Path', (($Entries + $Path) -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
			$Changed = $true
		}
	} finally {
		$Key.Close()
	}

	if ($Changed) { Send-EnvironmentChangeBroadcast }

	# Current session (skipped under -WhatIf or when -Confirm was declined)
	if (-not ($Changed -or $Present)) { return $false }
	$SessionEntries = @($env:Path -split ';' | Where-Object { $_.Trim() -ne '' })
	if (-not ($SessionEntries | Where-Object { $_.TrimEnd('\') -eq $Target })) {
		$env:Path = (($SessionEntries + $Target) -join ';')
	}

	return $Changed
}

Function Add-PinToTaskbar {
	<#
	.SYNOPSIS
		Pins a desktop app, with optional arguments, to the taskbar for the current user, a named user, or all users.
	.DESCRIPTION
		Uses the method Microsoft supports for Windows 10 and 11: a taskbar layout XML file applied by the
		"Start Layout" policy. By default the pin is for the current user only (the User Configuration
		version of the policy). -User picks another account and -AllUsers sets the machine policy instead,
		which covers every user on the computer, including future users.

		1. Creates a normal (non-advertised) shortcut with the target, arguments, working directory and icon
		   you give. It goes in the user's own Start Menu, or in the All Users Start Menu with -AllUsers.
		   This is the shortcut that gets pinned, so its settings are fully under your control.
		2. Adds that shortcut to a taskbar layout XML in %ProgramData%\MauleTech:
		   TaskbarLayout-<SID>.xml for one user, or TaskbarLayout.xml for all users.
		   Pins already in the file are kept, so you can run this once per app.
		3. Sets the policy values LockedStartLayout=1 and StartLayoutFile=<layout path> under
		   Software\Policies\Microsoft\Windows\Explorer in that user's registry (HKEY_USERS\<SID>),
		   or in HKLM with -AllUsers.

		Pins appear at the user's next sign-in. Placing a shortcut in
		%APPDATA%\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar is not enough on its own,
		because Explorer also tracks pins in HKCU\...\Explorer\Taskband, which is undocumented.
	.PARAMETER Name
		Name of the shortcut and the label shown in Start, without ".lnk". Example: "MailCraft"
	.PARAMETER TargetPath
		Full path to the program. Example: "C:\Program Files\MailCraft\mailcraft.exe"
	.PARAMETER Arguments
		Command-line arguments for the program. Example: "--control 7991"
	.PARAMETER WorkingDirectory
		The "Start in" folder. Defaults to the folder that contains TargetPath.
	.PARAMETER IconLocation
		Icon path and index, such as "C:\Program Files\MailCraft\mailcraft.exe,0". Defaults to the first icon in TargetPath.
	.PARAMETER Description
		The shortcut's Comment field, shown as its tooltip.
	.PARAMETER WindowStyle
		Normal (default), Maximized or Minimized.
	.PARAMETER User
		Pin for this account instead of the current user: "name", "DOMAIN\name" or "AzureAD\name".
		The user must have signed in to this computer before. Works while they are signed out.
	.PARAMETER AllUsers
		Pin for every user on the computer, including future users, using the machine policy.
	.PARAMETER PinGeneration
		Windows 11 23H2 with KB5060826 or 24H2 with KB5060829 and later only. Lets users unpin the app without
		it being pinned again at the next policy refresh. Raise the number to pin it again.
		On older builds the whole taskbar layout fails to apply, so only use it on patched devices.
	.PARAMETER LayoutPath
		Use this layout XML file instead of the default in %ProgramData%\MauleTech.
	.PARAMETER Force
		Replace a Start Layout policy that already points at a different file.
	.EXAMPLE
		Add-PinToTaskbar -Name "MailCraft" -TargetPath "C:\Program Files\MailCraft\mailcraft.exe" -Arguments "--control 7991"
		Pins MailCraft with its control port argument for the current user.
	.EXAMPLE
		Add-PinToTaskbar -Name "MailCraft" -TargetPath "C:\Program Files\MailCraft\mailcraft.exe" -Arguments "--control 7991" -User "jsmith"
		Pins MailCraft for jsmith, even when run as SYSTEM from an RMM tool or while jsmith is signed out.
	.EXAMPLE
		Add-PinToTaskbar -Name "MailCraft" -TargetPath "C:\Program Files\MailCraft\mailcraft.exe" -Arguments "--control 7991" -AllUsers
		Pins MailCraft for every user, current and future.
	.NOTES
		Requires administrator rights, because the policy keys are read-only for standard users.
		Run as SYSTEM with no -User, it pins for the user signed in at the console.
		Pins apply at the next sign-in. By default, policy pins come back at the next policy refresh if the user
		unpins them (see -PinGeneration). Policy pins are placed after the default and user-pinned apps.
		A user's own layout replaces the all-users layout for that user. When a user layout is first created,
		it is seeded with the all-users pins, but later -AllUsers pins will not reach that user.
		Windows 10: a policy layout that only has a taskbar section also locks the Start tiles to the Windows default.
		Undo with Remove-PinFromTaskbar.
		Reference: https://learn.microsoft.com/windows/configuration/taskbar/pinned-apps
	#>
	[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'CurrentUser')]
	param(
		[Parameter(Mandatory = $true)]
		[ValidateNotNullOrEmpty()]
		[string]$Name,

		[Parameter(Mandatory = $true)]
		[ValidateNotNullOrEmpty()]
		[string]$TargetPath,

		[string]$Arguments,

		[string]$WorkingDirectory,

		[string]$IconLocation,

		[string]$Description,

		[ValidateSet('Normal', 'Maximized', 'Minimized')]
		[string]$WindowStyle = 'Normal',

		[Parameter(Mandatory = $true, ParameterSetName = 'User')]
		[ValidateNotNullOrEmpty()]
		[string]$User,

		[Parameter(Mandatory = $true, ParameterSetName = 'AllUsers')]
		[switch]$AllUsers,

		[ValidateRange(1, 2147483647)]
		[int]$PinGeneration,

		[string]$LayoutPath,

		[switch]$Force
	)

	if ($Name.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0) {
		Write-Host "The name '$Name' contains characters that are not allowed in a file name." -ForegroundColor Red
		return
	}

	$isElevated = ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
	if (-not $isElevated) {
		Write-Host "Add-PinToTaskbar must be run as administrator." -ForegroundColor Red
		return
	}

	try {
		$target = Get-TaskbarPinTarget -User $User -AllUsers:$AllUsers
	} catch {
		Write-Host $_.Exception.Message -ForegroundColor Red
		return
	}

	try {
		Write-Host "Pinning '$Name' for: $($target.UserName)" -ForegroundColor Cyan
		if (-not $LayoutPath) { $LayoutPath = $target.LayoutPath }
		$LayoutPath = [System.IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($LayoutPath))
		$policyKey = $target.PolicyKey
		$machinePolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'

		# Do not take over a Start Layout policy that something else manages
		$existingPolicy = Get-ItemProperty -LiteralPath $policyKey -ErrorAction SilentlyContinue
		if ($existingPolicy -and $existingPolicy.StartLayoutFile) {
			$existingFile = [Environment]::ExpandEnvironmentVariables($existingPolicy.StartLayoutFile)
			if ($existingFile -ine $LayoutPath -and -not $Force) {
				Write-Host "A Start Layout policy for $($target.UserName) already points at '$existingFile'." -ForegroundColor Red
				Write-Host "If a domain GPO set it, change that GPO instead. Otherwise rerun with -LayoutPath '$existingFile' to add to it, or -Force to replace it." -ForegroundColor Yellow
				return
			}
		}
		$mdmStart = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Start' -ErrorAction SilentlyContinue
		if ($mdmStart -and $mdmStart.StartLayout) {
			Write-Host "An MDM (Intune) Start Layout policy appears to be set on this device. It may conflict with this policy." -ForegroundColor Yellow
		}
		if ($target.Scope -eq 'AllUsers') {
			# A user's own layout wins over the machine layout, so those users will not see all-users pins
			foreach ($hive in @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' })) {
				$userPolicy = Get-ItemProperty -LiteralPath "$($hive.PSPath)\Software\Policies\Microsoft\Windows\Explorer" -ErrorAction SilentlyContinue
				if ($userPolicy -and $userPolicy.StartLayoutFile) {
					Write-Host "Note: user $($hive.PSChildName) has a per-user layout ($($userPolicy.StartLayoutFile)), so they will not get all-users pins." -ForegroundColor Yellow
				}
			}
		}

		$build = [Environment]::OSVersion.Version.Build
		if ($build -lt 22000) {
			Write-Host "Windows 10 detected: a policy layout with only a taskbar section also locks the Start tiles to the Windows default." -ForegroundColor Yellow
		}
		if ($PSBoundParameters.ContainsKey('PinGeneration')) {
			Write-Host "PinGeneration needs Windows 11 23H2 (KB5060826) or 24H2 (KB5060829) or later. On older builds no taskbar pins from this layout apply." -ForegroundColor Yellow
		}

		if (-not (Test-Path -LiteralPath $TargetPath -PathType Leaf)) {
			Write-Host "Warning: '$TargetPath' was not found. The shortcut will still be created, but the pin will not show until the program exists." -ForegroundColor Yellow
		}

		# 1. Create a plain shortcut in the user's (or All Users) Start Menu
		$shortcutPath = Join-Path -Path $target.StartMenuDir -ChildPath "$Name.lnk"
		$linkPathForXml = "$($target.XmlStartMenuDir)\$Name.lnk"

		if (-not $WorkingDirectory) { $WorkingDirectory = Split-Path -Path $TargetPath -Parent }
		if (-not $IconLocation) { $IconLocation = "$TargetPath,0" }
		$windowStyleMap = @{ 'Normal' = 1; 'Maximized' = 3; 'Minimized' = 7 }

		if ($PSCmdlet.ShouldProcess($shortcutPath, "Create shortcut to '$TargetPath $Arguments'")) {
			if (-not (Test-Path -LiteralPath $target.StartMenuDir)) {
				New-Item -Path $target.StartMenuDir -ItemType Directory -Force | Out-Null
			}
			if (Test-Path -LiteralPath $shortcutPath) {
				Write-Host "Replacing existing shortcut: $shortcutPath" -ForegroundColor Yellow
			}
			$WshShell = New-Object -ComObject WScript.Shell
			try {
				$Shortcut = $WshShell.CreateShortcut($shortcutPath)
				$Shortcut.TargetPath = $TargetPath
				$Shortcut.Arguments = [string]$Arguments
				$Shortcut.WorkingDirectory = $WorkingDirectory
				$Shortcut.IconLocation = $IconLocation
				$Shortcut.WindowStyle = $windowStyleMap[$WindowStyle]
				if ($Description) { $Shortcut.Description = $Description }
				$Shortcut.Save()
			} finally {
				[void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($WshShell)
			}
			Write-Host "Created shortcut: $shortcutPath" -ForegroundColor Green
		}

		# 2. Add the shortcut to the taskbar layout XML
		$nsLayout = 'http://schemas.microsoft.com/Start/2014/LayoutModification'
		$nsDefault = 'http://schemas.microsoft.com/Start/2014/FullDefaultLayout'
		$nsTaskbar = 'http://schemas.microsoft.com/Start/2014/TaskbarLayout'
		$template = @"
<?xml version="1.0" encoding="utf-8"?>
<LayoutModificationTemplate xmlns="$nsLayout" xmlns:defaultlayout="$nsDefault" xmlns:start="http://schemas.microsoft.com/Start/2014/StartLayout" xmlns:taskbar="$nsTaskbar" Version="1">
  <CustomTaskbarLayoutCollection>
    <defaultlayout:TaskbarLayout>
      <taskbar:TaskbarPinList>
      </taskbar:TaskbarPinList>
    </defaultlayout:TaskbarLayout>
  </CustomTaskbarLayoutCollection>
</LayoutModificationTemplate>
"@

		# A new per-user layout starts from the all-users layout, because it replaces it for this user
		$sourcePath = $null
		if (Test-Path -LiteralPath $LayoutPath -PathType Leaf) {
			$sourcePath = $LayoutPath
		} elseif ($target.Scope -eq 'User') {
			$machinePolicy = Get-ItemProperty -LiteralPath $machinePolicyKey -ErrorAction SilentlyContinue
			if ($machinePolicy -and $machinePolicy.StartLayoutFile) {
				$machineFile = [Environment]::ExpandEnvironmentVariables($machinePolicy.StartLayoutFile)
				if (Test-Path -LiteralPath $machineFile -PathType Leaf) {
					$sourcePath = $machineFile
					Write-Host "Starting from the all-users layout ($machineFile) so this user keeps those pins." -ForegroundColor Cyan
				}
			}
		}

		$xml = New-Object System.Xml.XmlDocument
		$xml.XmlResolver = $null
		try {
			if ($sourcePath) {
				# DTDs are refused so a tampered file cannot expand entities or reach external resources
				$readerSettings = New-Object System.Xml.XmlReaderSettings
				$readerSettings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
				$readerSettings.XmlResolver = $null
				$reader = [System.Xml.XmlReader]::Create($sourcePath, $readerSettings)
				try { $xml.Load($reader) } finally { $reader.Dispose() }
				Write-Verbose "Loaded layout: $sourcePath"
			} else {
				$xml.LoadXml($template)
				Write-Verbose "Starting a new layout file: $LayoutPath"
			}
		} catch {
			Write-Host "Could not read the layout file '$sourcePath': $($_.Exception.Message)" -ForegroundColor Red
			return
		}

		$nsMgr = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
		$nsMgr.AddNamespace('lm', $nsLayout)
		$nsMgr.AddNamespace('dl', $nsDefault)
		$nsMgr.AddNamespace('tb', $nsTaskbar)
		$pinList = $xml.SelectSingleNode('/lm:LayoutModificationTemplate/lm:CustomTaskbarLayoutCollection/dl:TaskbarLayout[not(@Region)]/tb:TaskbarPinList', $nsMgr)
		if (-not $pinList) {
			Write-Host "'$sourcePath' has no taskbar pin list without a Region. Add the pin to that file by hand, or use a different -LayoutPath." -ForegroundColor Red
			return
		}

		$pinNode = $null
		foreach ($node in @($pinList.SelectNodes('tb:DesktopApp', $nsMgr))) {
			$linkPath = $node.GetAttribute('DesktopApplicationLinkPath')
			if ($linkPath -ieq $linkPathForXml) {
				$pinNode = $node
			} elseif ($linkPath -eq '#leaveempty') {
				# Placeholder from Microsoft's "remove pins" sample; not needed once a real pin exists
				[void]$pinList.RemoveChild($node)
			}
		}
		if ($pinNode) {
			Write-Host "'$Name' is already in the taskbar layout." -ForegroundColor Cyan
		} else {
			$pinNode = $xml.CreateElement('taskbar', 'DesktopApp', $nsTaskbar)
			$pinNode.SetAttribute('DesktopApplicationLinkPath', $linkPathForXml)
			[void]$pinList.AppendChild($pinNode)
		}
		if ($PSBoundParameters.ContainsKey('PinGeneration')) {
			$pinNode.SetAttribute('PinGeneration', [string]$PinGeneration)
		}

		if ($PSCmdlet.ShouldProcess($LayoutPath, "Save taskbar layout")) {
			$layoutDir = Split-Path -Path $LayoutPath -Parent
			if (-not (Test-Path -LiteralPath $layoutDir)) {
				New-Item -Path $layoutDir -ItemType Directory -Force | Out-Null
			}
			# Saving every time also updates the file timestamp, which is what tells Windows to reapply the layout at sign-in
			$writerSettings = New-Object System.Xml.XmlWriterSettings
			$writerSettings.Indent = $true
			$writerSettings.Encoding = New-Object System.Text.UTF8Encoding($false)
			$writer = [System.Xml.XmlWriter]::Create($LayoutPath, $writerSettings)
			try { $xml.Save($writer) } finally { $writer.Dispose() }
			Write-Host "Saved taskbar layout: $LayoutPath" -ForegroundColor Green
		}

		# 3. Point the Start Layout policy at the layout file
		if ($PSCmdlet.ShouldProcess($policyKey, "Set LockedStartLayout=1 and StartLayoutFile=$LayoutPath")) {
			if (-not (Test-Path -LiteralPath $policyKey)) {
				New-Item -Path $policyKey -Force | Out-Null
			}
			New-ItemProperty -LiteralPath $policyKey -Name 'LockedStartLayout' -Value 1 -PropertyType DWord -Force | Out-Null
			New-ItemProperty -LiteralPath $policyKey -Name 'StartLayoutFile' -Value $LayoutPath -PropertyType ExpandString -Force | Out-Null
			Write-Host "Start Layout policy set. '$Name' will be pinned for $($target.UserName) at the next sign-in." -ForegroundColor Green
		}

		Write-Output ([PSCustomObject]@{
			Name         = $Name
			PinnedFor    = $target.UserName
			ShortcutPath = $shortcutPath
			LayoutPath   = $LayoutPath
			PolicyKey    = $policyKey
			Target       = $TargetPath
			Arguments    = $Arguments
		})
	} finally {
		if ($target.HiveLoaded) {
			# Registry handles must be released before the hive can be unloaded
			[GC]::Collect()
			[GC]::WaitForPendingFinalizers()
			$null = & reg.exe unload "HKU\$($target.SID)" 2>&1
			if ($LASTEXITCODE -ne 0) {
				Write-Host "Could not unload the registry hive HKU\$($target.SID). It will unload at the next restart." -ForegroundColor Yellow
			}
		}
	}
}

Function Add-RDPShortcut {
	<#
	.SYNOPSIS
		This script will create an rdp desktop shortcut with your specified options. It can create a shortcut for all users (including new ones) or existing ones only.
	.DESCRIPTION
		This script will create an rdp desktop shortcut with your specified options.
		It can create a shortcut for all users (including new ones) or existing ones only.
		Supports importing client configurations from a CSV file using the -Code parameter.
		Automatically detects and handles OneDrive folder redirection for Desktop locations.
		When an RD Gateway is specified, it will be explicitly used for all connections.
		If no name is specified, auto-generates name based on gateway/target and user.
	.EXAMPLE
		To Create a windowed RDP Shortcut simply specify the size, the name of the shortcut and which users the shortcut is for. You can also specify "MultiMon" for multi-monitor support. Or a gateway to use.

		PS C:> New-RDPShortcut -Name "Test" -RDPTarget "SRV19-TEST" -RDPUser "TEST\jsmith" -Width "1920" -Height "1080" -AllExistingUsers

		Creating Shortcut at C:\Users\JohnSmith\Desktop\Test.rdp

	.EXAMPLE
		To create an RDP shortcut using a client code from the CSV configuration:

		PS C:> New-RDPShortcut -Code "RHCO" -AllUsers

		Creates: rhcocpa.firmdesktop.com - AllUsers.rdp

	.EXAMPLE
		To create an RDP shortcut for a specific user with auto-naming:

		PS C:> New-RDPShortcut -Code "OSOL" -User "ryans"

		Creates: osol.firmdesktop.com - ryans.rdp

	.PARAMETER Code
		Client code to import settings from the CSV configuration file.

	.PARAMETER NAME
		Name of the shortcut ex. "Login Portal". If not specified, auto-generates based on gateway/target and user.

	.PARAMETER RDPtarget
		IP Address or DNS Name and port to the RDS Host ex. "TEST-RDSH:28665".

	.PARAMETER RDPuser
		Username to autofill in username field.

	.PARAMETER AlwaysPrompt
		Always Prompt for credentials.

	.PARAMETER Gateway
		IP Address or DNS Name and port of the RD Gateway ex. "TEST\rdp.example.com:4433".

	.PARAMETER SeperateGateWayCreds
		If the RDS Gateway uses different creds than the Session Host use this parameter.

	.PARAMETER LoadBalanceInfo
		Load balance info string for RDS collections ex. "tsv://MS Terminal Services Plugin.1.RDN".

	.PARAMETER FullScreen
		RDP Shortcut should open window in 'FullScreen' mode.

	.PARAMETER MultiMon
		RDP Shortcut should open window with Multi-Monitor Support enabled.

	.PARAMETER Width
		Width of RDP Window should open ex. "1920".

	.PARAMETER Height
		Height of RDP Window shortcut should open ex. "1080".

	.PARAMETER EnableDrives
		Enable drive redirection. Default is all drives except C:.

	.PARAMETER EnableLocation
		Enable location redirection. Default is true.

	.PARAMETER EnableVideoCapture
		Enable video capture devices. Default is true.

	.PARAMETER EnablePnPDevices
		Enable other PnP devices. Default is true.

	.PARAMETER AllExistingUsers
		Create the Shortcut for all existing users but not new users ex. C:\Users\*\Desktop\shortcut.lnk.

	.PARAMETER ExcludeUsers
		Comma seperated list of users to exclude from shortcut placement.

	.PARAMETER AllUsers
		Create the Shortcut in C:\Users\Public\Desktop.

	.PARAMETER PassThru
		Return the paths of created RDP files.

	.PARAMETER SigningPassword
		Password to decrypt the Azure Key Vault signing config from BinCache. When provided,
		each created RDP file will be digitally signed to suppress the Unknown Publisher
		security warning.

	.OUTPUTS
		System.String[]
		When using -PassThru, returns an array of created RDP file paths.

	.NOTES
		This function requires administrative privileges to create shortcuts in Public or other user directories.
		The function automatically detects OneDrive folder redirection and creates shortcuts in the correct location.
		If a user's Desktop is redirected to OneDrive, the shortcut will be created in the OneDrive Desktop folder.

		Auto-naming behavior when -Name is not specified:
		- Uses Gateway address if specified, otherwise uses RDPTarget
		- Appends user designation: username, "AllUsers", or "AllExistingUsers"
		- Example: "gateway.domain.com:443 - username.rdp"
	#>

	[CmdletBinding()]
	param (
		# Code + a destination switch are by far the most common invocation,
		# so they come first to make tab cycling through parameters land
		# on the placement options right after -Code.
		[Parameter()]
		[String]$Code,
		[Parameter()]
		[String]$User,
		[Parameter()]
		[Switch]$AllExistingUsers,
		[Parameter()]
		[Switch]$AllUsers,
		[Parameter()]
		[String]$Name,
		[Parameter()]
		[String]$RDPtarget,
		[Parameter()]
		[String]$RDPuser,
		[Parameter()]
		[Switch]$AlwaysPrompt = [System.Convert]::ToBoolean($env:alwaysPromptForRdpCredentials),
		[Parameter()]
		[String]$Gateway,
		[Parameter()]
		[Switch]$SeparateGateWayCreds = [System.Convert]::ToBoolean($env:separateRdpGatewayCredentials),
		[Parameter()]
		[String]$LoadBalanceInfo,
		[Parameter()]
		[Switch]$FullScreen,
		[Parameter()]
		[Switch]$MultiMon = $true,
		[Parameter()]
		[Int]$Width,
		[Parameter()]
		[Int]$Height,
		[Parameter()]
		[String]$EnableDrives = "AllButC",
		[Parameter()]
		[Switch]$EnableLocation = $true,
		[Parameter()]
		[Switch]$EnableVideoCapture = $true,
		[Parameter()]
		[Switch]$EnablePnPDevices = $true,
		[Parameter()]
		[Switch]$PassThru,
		[Parameter()]
		[String]$SigningPassword
	)

	begin {
		# Import configuration from CSV if Code parameter is provided
		if ($Code) {
			try {
				Write-Verbose "Fetching client configuration for code: $Code"
				$csvUrl = "https://raw.githubusercontent.com/MauleTech/BinCache/refs/heads/main/RDP_Codes.csv"
				$csvData = Invoke-RestMethod -Uri $csvUrl -Method Get
				$clients = $csvData | ConvertFrom-Csv

				$clientConfig = $clients | Where-Object { $_.Code -eq $Code }

				if ($clientConfig) {
					Write-Host "Found configuration for client code: $Code" -ForegroundColor Green

					# Apply CSV values only if the parameter wasn't explicitly provided
					if (!$PSBoundParameters.ContainsKey('Name') -and $clientConfig.Name) {
						$Name = $clientConfig.Name
					}
					if (!$PSBoundParameters.ContainsKey('RDPtarget') -and $clientConfig.RDPTarget) {
						$RDPtarget = $clientConfig.RDPTarget
					}
					if (!$PSBoundParameters.ContainsKey('RDPuser') -and $clientConfig.RDPUser) {
						$RDPuser = $clientConfig.RDPUser
					}
					if (!$PSBoundParameters.ContainsKey('Gateway') -and $clientConfig.Gateway) {
						$Gateway = $clientConfig.Gateway
					}
					if (!$PSBoundParameters.ContainsKey('LoadBalanceInfo') -and $clientConfig.LoadBalanceInfo) {
						$LoadBalanceInfo = $clientConfig.LoadBalanceInfo
					}
					if (!$PSBoundParameters.ContainsKey('AlwaysPrompt') -and $clientConfig.AlwaysPrompt) {
						$AlwaysPrompt = [System.Convert]::ToBoolean($clientConfig.AlwaysPrompt)
					}
					if (!$PSBoundParameters.ContainsKey('SeparateGateWayCreds') -and $clientConfig.SeparateGateWayCreds) {
						$SeparateGateWayCreds = [System.Convert]::ToBoolean($clientConfig.SeparateGateWayCreds)
					}
					if (!$PSBoundParameters.ContainsKey('FullScreen') -and $clientConfig.FullScreen) {
						$FullScreen = [System.Convert]::ToBoolean($clientConfig.FullScreen)
					}
					if (!$PSBoundParameters.ContainsKey('MultiMon') -and $clientConfig.MultiMon) {
						$MultiMon = [System.Convert]::ToBoolean($clientConfig.MultiMon)
					}
					if (!$PSBoundParameters.ContainsKey('Width') -and $clientConfig.Width) {
						$Width = [int]$clientConfig.Width
					}
					if (!$PSBoundParameters.ContainsKey('Height') -and $clientConfig.Height) {
						$Height = [int]$clientConfig.Height
					}
					if (!$PSBoundParameters.ContainsKey('EnableDrives') -and $clientConfig.EnableDrives) {
						$EnableDrives = $clientConfig.EnableDrives
					}
				}
				else {
					Write-Warning "No configuration found for client code: $Code"
				}
			}
			catch {
				Write-Error "Failed to fetch or parse CSV configuration: $_"
			}
		}

		# Replace existing params with form variables if they're used
		if ($env:shortcutName -and $env:shortcutName -notlike "null") { $Name = $env:shortcutName }
		if ($env:createTheShortcutFor -and $env:createTheShortcutFor -notlike "null") {
			if ($env:createTheShortcutFor -eq "All Users") { $AllUsers = $True }
			if ($env:createTheShortcutFor -eq "All Existing Users") { $AllExistingUsers = $True }
		}
		if ($env:rdpServerAddress -and $env:rdpServerAddress -notlike "null") { $RDPtarget = $env:rdpServerAddress }
		if ($env:rdpUsername -and $env:rdpUsername -notlike "null") { $RDPuser = $env:rdpUsername }
		if ($env:rdpGatewayServerAddress -and $env:rdpGatewayServerAddress -notlike "null") { $Gateway = $env:rdpGatewayServerAddress }
		if ($env:rdpWindowSize -and $env:rdpWindowSize -notlike "null") {
			if ($env:rdpWindowSize -eq "Fullscreen Multiple Monitor Mode") { $MultiMon = $True }
			if ($env:rdpWindowSize -eq "Fullscreen") { $FullScreen = $True }
		}
		if ($env:customRdpWindowWidth -and $env:customRdpWindowWidth -notlike "null") { $Width = $env:customRdpWindowWidth }
		if ($env:customRdpWindowHeight -and $env:customRdpWindowHeight -notlike "null") { $Height = $env:customRdpWindowHeight }

		# Output warnings for conflicting options
		if (($Width -and -not $Height ) -or ($Height -and -not $Width)) {
			Write-Warning "You forgot to include both the width and height. RDP Window will be in fullscreen mode."
		}

		if (($Width -or $Height) -and ($FullScreen -or $MultiMon)) {
			if ($MultiMon) {
				Write-Warning "Conflicting Display Option selected. Using Fullscreen Multi-monitor."
			}
			else {
				Write-Warning "Conflicting Display Option selected. Using Fullscreen."
			}
		}

		# Double-check that a user is specified for shortcut creation
		if (-not $AllUsers -and -not $AllExistingUsers -and -not $User) {
			Write-Error "You must specify which desktop to create the shortcut on!"
			return
		}

		# Double-check that a shortcut name was provided or can be generated
		if (-not $Name) {
			# Auto-generate name based on Gateway or RDPTarget
			if ($Gateway) {
				# Use gateway as base name (keep port for uniqueness)
				$Name = $Gateway
			} elseif ($RDPTarget) {
				# Use RDP target as base name (keep port for uniqueness)
				$Name = $RDPTarget
			} else {
				Write-Error "You must specify a name or have a target/gateway for auto-naming!"
				return
			}

			# Append user designation
			if ($AllUsers) {
				$Name = "$Name - AllUsers"
			} elseif ($AllExistingUsers) {
				$Name = "$Name - AllExistingUsers"
			} elseif ($User) {
				$Name = "$Name - $User"
			} else {
				$Name = "$Name - $env:USERNAME"
			}

			Write-Verbose "Auto-generated shortcut name: $Name"
		}

		if (-not $RDPtarget) {
			Write-Error "You must specify an RDP target!"
			return
		}

		# Creating a shortcut at C:\Users\Public\Desktop requires admin rights
		function Test-IsElevated {
			$id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
			$p = New-Object System.Security.Principal.WindowsPrincipal($id)
			$p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
		}

		if (!(Test-IsElevated)) {
			Write-Error -Message "Access Denied. Please run with Administrator privileges."
			return
		}

		# Revert to the previous RDP redirection warning dialog. Setting
		# RedirectionWarningDialogVersion=1 suppresses the new (post-April-2024)
		# security dialog. Documented at learn.microsoft.com under
		# "Understanding security warnings when opening Remote Desktop (RDP) files".
		try {
			$rdpClientRegPath = "HKLM:\Software\Policies\Microsoft\Windows NT\Terminal Services\Client"
			if (-not (Test-Path -LiteralPath $rdpClientRegPath)) {
				New-Item -Path $rdpClientRegPath -Force | Out-Null
			}
			Set-ItemProperty -LiteralPath $rdpClientRegPath -Name "RedirectionWarningDialogVersion" -Value 1 -Type DWord -Force
		}
		catch {
			Write-Warning "Failed to set RedirectionWarningDialogVersion: $_"
		}

		# Get the actual Desktop folder path for a user (handles OneDrive redirection)
		function Get-UserDesktopPath {
			param (
				[Parameter(Mandatory=$true)]
				[String]$UserSID,
				[Parameter()]
				[String]$DefaultPath
			)

			try {
				# Try to get the actual Desktop path from the user registry
				$regPath = "Registry::HKEY_USERS\$UserSID\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
				if (Test-Path $regPath) {
					$desktopPath = (Get-ItemProperty -Path $regPath -Name "Desktop" -ErrorAction SilentlyContinue).Desktop
					if ($desktopPath) {
						# Replace %USERPROFILE% before expanding other env vars, because
						# ExpandEnvironmentVariables runs in the current (possibly SYSTEM) context
						# and would substitute the wrong profile path for the target user.
						if ($desktopPath -like "*%USERPROFILE%*" -and $DefaultPath) {
							$userProfilePath = Split-Path -Parent $DefaultPath
							$desktopPath = $desktopPath -replace '%USERPROFILE%', $userProfilePath
						}
						# Expand any remaining environment variables (e.g. OneDrive paths)
						$desktopPath = [Environment]::ExpandEnvironmentVariables($desktopPath)
						if (Test-Path $desktopPath) {
							Write-Verbose "Found redirected Desktop for SID ${UserSID} at: $desktopPath"
							return $desktopPath
						}
						else {
							Write-Verbose "Redirected path doesn't exist, using default: $DefaultPath"
						}
					}
				}
			}
			catch {
				Write-Verbose "Could not read registry for SID ${UserSID}: $_"
			}

			# Fallback to default path
			Write-Verbose "Using default Desktop path for SID ${UserSID}: $DefaultPath"
			return $DefaultPath
		}

		# Retrieve all registry paths for actual users (excluding system or network service accounts)
		function Get-UserHives {
			param (
				[Parameter()]
				[ValidateSet('AzureAD', 'DomainAndLocal', 'All')]
				[String]$Type = "All",
				[Parameter()]
				[String[]]$ExcludedUsers,
				[Parameter()]
				[switch]$IncludeDefault
			)

			# User account SIDs follow a particular pattern
			$Patterns = switch ($Type) {
				"AzureAD" { "S-1-12-1-(\d+-?){4}$" }
				"DomainAndLocal" { "S-1-5-21-(\d+-?){4}$" }
				"All" { "S-1-12-1-(\d+-?){4}$" ; "S-1-5-21-(\d+-?){4}$" }
			}

			# Get NTuser.dat file to load each users registry hive
			$UserProfiles = Foreach ($Pattern in $Patterns) {
				Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\*" |
					Where-Object { $_.PSChildName -match $Pattern } |
					Select-Object @{Name = "SID"; Expression = { $_.PSChildName } },
					@{Name = "UserHive"; Expression = { "$($_.ProfileImagePath)\NTuser.dat" } },
					@{Name = "UserName"; Expression = { "$($_.ProfileImagePath | Split-Path -Leaf)" } },
					@{Name = "Path"; Expression = { $_.ProfileImagePath } },
					@{Name = "DesktopPath"; Expression = {
						$defaultDesktop = "$($_.ProfileImagePath)\Desktop"
						Get-UserDesktopPath -UserSID $_.PSChildName -DefaultPath $defaultDesktop
					}}
			}

			# In some cases, retrieve the .Default user information
			switch ($IncludeDefault) {
				$True {
					$DefaultProfile = "" | Select-Object UserName, SID, UserHive, Path, DesktopPath
					$DefaultProfile.UserName = "Default"
					$DefaultProfile.SID = "DefaultProfile"
					$DefaultProfile.Userhive = "$env:SystemDrive\Users\Default\NTUSER.DAT"
					$DefaultProfile.Path = "C:\Users\Default"
					$DefaultProfile.DesktopPath = "C:\Users\Default\Desktop"

					$DefaultProfile | Where-Object { $ExcludedUsers -notcontains $_.UserName }
				}
			}

			# Deduplicate by ProfileImagePath: hybrid AAD-joined machines have both an AzureAD
			# and a local SID entry in the ProfileList that share the same folder, causing both
			# pattern passes to return the same profile and generate duplicate shortcut paths.
			$UserProfiles | Sort-Object -Property Path -Unique | Where-Object { $ExcludedUsers -notcontains $_.UserName }
		}
	}
	process {
		$script:hasErrors = $false
		$ShortcutPath = New-Object System.Collections.Generic.List[String]

		# Create the filenames for the path
		if ($RDPTarget) { $File = "$Name.rdp" }

		# Build the paths and add them to the ShortcutPath list
		if ($AllUsers) {
			# For All Users, check if Public Desktop is redirected
			$publicDesktop = [Environment]::GetFolderPath('CommonDesktopDirectory')
			if (-not $publicDesktop) {
				$publicDesktop = "$env:Public\Desktop"
			}
			$ShortcutPath.Add("$publicDesktop\$File")
		}

		if ($AllExistingUsers) {
			$UserProfiles = Get-UserHives -ExcludedUsers $ExcludeUsers
			# Loop through each user profile, using their actual Desktop path
			$UserProfiles | ForEach-Object {
				$ShortcutPath.Add("$($_.DesktopPath)\$File")
			}
		}

		if ($User) {
			# Always look up via the user's profile rather than GetFolderPath('Desktop').
			# GetFolderPath resolves against the running process's token, so when this
			# runs as SYSTEM (or any account that inherited $env:USERNAME from a user
			# shell) it would write to the wrong desktop.
			$UserProfiles = @(Get-UserHives | Where-Object { $_.Username -like $User })
			if ($UserProfiles.Count -eq 0) {
				Write-Error "User profile for '$User' not found"
				return
			}
			foreach ($UserProfile in $UserProfiles) {
				$ShortcutPath.Add("$($UserProfile.DesktopPath)\$File")
			}
		}

		$RDPFile = New-Object System.Collections.Generic.List[String]

		# Enhanced template with MSP-specific defaults
		# FIX 1: Changed gatewaycredentialssource from 4 to 0
		# FIX 2: Changed use redirection server name from 0 to 1
		$Template = @"
session bpp:i:24
compression:i:1
keyboardhook:i:2
audiocapturemode:i:1
videoplaybackmode:i:1
connection type:i:7
networkautodetect:i:1
bandwidthautodetect:i:1
displayconnectionbar:i:1
enableworkspacereconnect:i:0
disable wallpaper:i:0
allow font smoothing:i:1
allow desktop composition:i:0
disable full window drag:i:1
disable menu anims:i:1
disable themes:i:0
disable cursor setting:i:0
bitmapcachepersistenable:i:1
audiomode:i:0
redirectprinters:i:1
redirectcomports:i:0
redirectsmartcards:i:0
redirectwebauthn:i:0
redirectclipboard:i:1
redirectposdevices:i:0
autoreconnection enabled:i:1
authentication level:i:2
negotiate security layer:i:1
remoteapplicationmode:i:0
alternate shell:s:
shell working directory:s:
gatewaycredentialssource:i:0
gatewaybrokeringtype:i:0
use redirection server name:i:1
rdgiskdcproxy:i:0
kdcproxyname:s:
enablerdsaadauth:i:0
prompt for credentials on client:i:1
server port:i:3389
"@
		$RDPFile.Add($Template)

		# Process drive redirection settings
		# FIX 4: Added redirectdrives:i:1 for drive redirection
		$driveList = ""
		switch ($EnableDrives) {
			"All" {
				$RDPFile.Add("drivestoredirect:s:*")
				$RDPFile.Add("redirectdrives:i:1")
			}
			"None" {
				$RDPFile.Add("drivestoredirect:s:")
				$RDPFile.Add("redirectdrives:i:0")
			}
			"AllButC" {
				# Get all drive letters except C
				$drives = Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Name -ne 'C' } | ForEach-Object { $_.Name }
				if ($drives) {
					$driveList = ($drives | ForEach-Object { "${_}:" }) -join ";"
					$RDPFile.Add("drivestoredirect:s:$driveList")
				} else {
					$RDPFile.Add("drivestoredirect:s:*")
				}
				$RDPFile.Add("redirectdrives:i:1")
			}
			default {
				# Specific drives provided
				$RDPFile.Add("drivestoredirect:s:$EnableDrives")
				$RDPFile.Add("redirectdrives:i:1")
			}
		}

		# Add location redirection
		if ($EnableLocation) {
			$RDPFile.Add("redirectlocation:i:1")
		} else {
			$RDPFile.Add("redirectlocation:i:0")
		}

		# Add video capture redirection
		if ($EnableVideoCapture) {
			$RDPFile.Add("camerastoredirect:s:*")
			$RDPFile.Add("devicestoredirect:s:*")
		} else {
			$RDPFile.Add("camerastoredirect:s:")
			$RDPFile.Add("devicestoredirect:s:")
		}

		# Add PnP device redirection
		if ($EnablePnPDevices) {
			$RDPFile.Add("usbdevicestoredirect:s:*")
		} else {
			$RDPFile.Add("usbdevicestoredirect:s:")
		}

		# This will generate the actual .rdp file
		$CreatedFiles = New-Object System.Collections.Generic.List[String]

		$ShortcutPath | ForEach-Object {
			# Create a fresh RDP file for each shortcut path
			$CurrentRDPFile = New-Object System.Collections.Generic.List[String]
			$CurrentRDPFile.AddRange($RDPFile)

			$CurrentRDPFile.Add("full address:s:$RDPTarget")

			# FIX 3: Add workspace id and alternate full address for RD Connection Broker support
			$CurrentRDPFile.Add("alternate full address:s:$RDPTarget")
			$CurrentRDPFile.Add("workspace id:s:$RDPTarget")

			if ($Gateway) {
				$CurrentRDPFile.Add("gatewayhostname:s:$Gateway")
			}

			if ($LoadBalanceInfo) {
				$CurrentRDPFile.Add("loadbalanceinfo:s:$LoadBalanceInfo")
			}

			if ($Width) { $CurrentRDPFile.Add("desktopwidth:i:$Width") }
			if ($Height) { $CurrentRDPFile.Add("desktopheight:i:$Height") }
			if ($MultiMon) { $CurrentRDPFile.Add("use multimon:i:1") } else { $CurrentRDPFile.Add("use multimon:i:0") }
			if ($FullScreen -or $MultiMon -or !$Height -or !$Width) {
				$CurrentRDPFile.Add("screen mode id:i:2")
			} else {
				$CurrentRDPFile.Add("screen mode id:i:1")
			}
			if ($AlwaysPrompt) {
				$CurrentRDPFile.Add("prompt for credentials:i:1")
			} else {
				$CurrentRDPFile.Add("prompt for credentials:i:0")
			}

			# Gateway usage method settings
			if ($Gateway) {
				# When Gateway is specified, always use it explicitly
				$CurrentRDPFile.Add("gatewayusagemethod:i:1")
				$CurrentRDPFile.Add("gatewayprofileusagemethod:i:1")
			} else {
				# When no Gateway specified, don't use one
				$CurrentRDPFile.Add("gatewayusagemethod:i:0")
			}

			if ($SeparateGateWayCreds) {
				$CurrentRDPFile.Add("promptcredentialonce:i:0")
			}
			else {
				$CurrentRDPFile.Add("promptcredentialonce:i:1")
			}

			if ($RDPUser) {
				$CurrentRDPFile.Add("username:s:$RDPUser")
			}

			# Add window position string
			$CurrentRDPFile.Add("winposstr:s:0,3,0,0,800,600")

			# Add remote app mouse move inject
			$CurrentRDPFile.Add("remoteappmousemoveinject:i:1")

			Write-Host "Creating Shortcut at $_"

			# Write RDP file with Unicode encoding
			$CurrentRDPFile | Out-File $_ -Encoding Unicode

			if (!(Test-Path $_ -ErrorAction SilentlyContinue)) {
				Write-Error "Unable to create Shortcut at $_"
				$script:hasErrors = $true
			}
			else {
				$CreatedFiles.Add($_)
			}
		}

		if ($script:hasErrors) {
			Write-Error "One or more shortcuts failed to create"
			if (-not $PassThru) {
				return
			}
		}
		else {
			Write-Host "Successfully created RDP shortcuts" -ForegroundColor Green
		}

		if (-not [string]::IsNullOrEmpty($SigningPassword) -and $CreatedFiles.Count -gt 0) {
			Set-RDPSignature -Path $CreatedFiles.ToArray() -SigningPassword $SigningPassword
		}

		# Return created file paths if PassThru is specified
		if ($PassThru) {
			return $CreatedFiles.ToArray()
		}
	}
	end {
	}
}

Function Add-WebShortcut{
	param
	(
		[string]$Label,
		[string]$Url
	)

	Write-Host "Adding a shortcut to $Label to the desktop"
	$Shell = New-Object -ComObject ("WScript.Shell")
	$URLFilePath = $env:Public + "\Desktop\" + $Label + ".url"
	$Favorite = $Shell.CreateShortcut($URLFilePath)
	$Favorite.TargetPath = $Url
	$Favorite.Save()
}

Function Add-RDPCertificate {
<#
.SYNOPSIS
	Extracts the signing certificate from a signed RDP file and adds it to the Trusted Publishers store.
.DESCRIPTION
	Reads the signature:s: field from one or more signed .rdp files, extracts the signer's certificate
	from the embedded PKCS#7 data, and imports it to Cert:\LocalMachine\TrustedPublisher (falling back
	to Cert:\CurrentUser\TrustedPublisher if the machine store is inaccessible). Once the certificate
	is trusted, Windows will not show the Unknown Publisher security warning when launching the file.
.PARAMETER Path
	One or more paths to signed .rdp files. Accepts pipeline input from Get-ChildItem.
.PARAMETER CurrentUser
	Import to the current user's Trusted Publishers store rather than the local machine store.
.EXAMPLE
	Add-RDPCertificate -Path "C:\Users\Public\Desktop\Server.rdp"
	Trusts the signing certificate from a single RDP file.
.EXAMPLE
	Get-ChildItem "C:\RDP Files" -Filter *.rdp | Add-RDPCertificate
	Trusts the signing certificate from all RDP files in a folder.
#>
	[CmdletBinding(SupportsShouldProcess)]
	param(
		[Parameter(Mandatory=$true, ValueFromPipeline=$true, ValueFromPipelineByPropertyName=$true)]
		[Alias('FullName')]
		[string[]]$Path,
		[Parameter()]
		[switch]$CurrentUser
	)

	begin {
		Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
	}

	process {
		foreach ($rdpFile in $Path) {
			if (-not (Test-Path $rdpFile -PathType Leaf)) {
				Write-Host "File not found: $rdpFile" -ForegroundColor Red
				continue
			}
			if ([System.IO.Path]::GetExtension($rdpFile) -ine '.rdp') {
				Write-Host "Not an RDP file: $rdpFile" -ForegroundColor Red
				continue
			}

			$content = Get-Content -Path $rdpFile -Raw
			if ($content -notmatch '(?m)^signature:s:(.+)$') {
				Write-Host "$(Split-Path $rdpFile -Leaf): no signature found -- file is not signed." -ForegroundColor Yellow
				continue
			}
			# RDP signature values may contain embedded whitespace from line-wrapping
			$sigBase64 = $Matches[1].Trim() -replace '\s+', ''

			try {
				$sigBytes = [Convert]::FromBase64String($sigBase64)
			} catch {
				Write-Host "$(Split-Path $rdpFile -Leaf): failed to decode signature: $_" -ForegroundColor Red
				continue
			}

			try {
				# rdpsign.exe prepends a 12-byte proprietary header before the PKCS#7 blob.
				# Locate the ASN.1 SEQUENCE tag (0x30) to skip it.
				$pkcs7Start = 0
				for ($i = 0; $i -lt [Math]::Min(32, $sigBytes.Length); $i++) {
					if ($sigBytes[$i] -eq 0x30) { $pkcs7Start = $i; break }
				}
				$pkcs7Bytes = $sigBytes[$pkcs7Start..($sigBytes.Length - 1)]
				$cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
				$cms.Decode($pkcs7Bytes)
				$cert = $cms.SignerInfos[0].Certificate
			} catch {
				Write-Host "$(Split-Path $rdpFile -Leaf): failed to parse signature: $_" -ForegroundColor Red
				continue
			}

			if ($null -eq $cert) {
				Write-Host "$(Split-Path $rdpFile -Leaf): no certificate embedded in signature." -ForegroundColor Yellow
				continue
			}

			Write-Host "$(Split-Path $rdpFile -Leaf)" -ForegroundColor Cyan
			Write-Host "  Subject:    $($cert.Subject)" -ForegroundColor Gray
			Write-Host "  Thumbprint: $($cert.Thumbprint)" -ForegroundColor Gray
			Write-Host "  Expires:    $($cert.NotAfter.ToString('yyyy-MM-dd'))" -ForegroundColor Gray

			$storeLocation = if ($CurrentUser) {
				[System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
			} else {
				[System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
			}

			$trusted = $false
			$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('TrustedPublisher', $storeLocation)
			try {
				$store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
				if ($store.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }) {
					Write-Host "  Already trusted in $storeLocation\TrustedPublisher." -ForegroundColor Green
					$trusted = $true
				} elseif ($PSCmdlet.ShouldProcess("$storeLocation\TrustedPublisher", "Add certificate '$($cert.Subject)'")) {
					$store.Add($cert)
					Write-Host "  [TRUSTED] Added to $storeLocation\TrustedPublisher." -ForegroundColor Green
					$trusted = $true
				}
			} catch {
				if (-not $CurrentUser) {
					Write-Host "  LocalMachine store not accessible, retrying with CurrentUser..." -ForegroundColor Yellow
				} else {
					Write-Host "  Failed to add certificate: $_" -ForegroundColor Red
				}
			} finally {
				$store.Close()
			}

			if (-not $trusted -and -not $CurrentUser) {
				$cuStore = New-Object System.Security.Cryptography.X509Certificates.X509Store(
					'TrustedPublisher',
					[System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser)
				try {
					$cuStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
					if ($cuStore.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }) {
						Write-Host "  Already trusted in CurrentUser\TrustedPublisher." -ForegroundColor Green
					} elseif ($PSCmdlet.ShouldProcess('CurrentUser\TrustedPublisher', "Add certificate '$($cert.Subject)'")) {
						$cuStore.Add($cert)
						Write-Host "  [TRUSTED] Added to CurrentUser\TrustedPublisher." -ForegroundColor Green
					}
				} catch {
					Write-Host "  Failed to add certificate: $_" -ForegroundColor Red
				} finally {
					$cuStore.Close()
				}
			}
		}
	}
}

Function Add-WiFiProfile {
	<#
	.SYNOPSIS
		Adds a Windows WiFi (WLAN) profile from profile XML.
	.DESCRIPTION
		Adds a wireless profile with "netsh wlan add profile". The profile can be passed as an XML
		string or as a path to an XML file, such as one created by "netsh wlan export profile".
		The XML is checked to be a WLANProfile document (DTDs are refused) before it is given to netsh.
		When an XML string is passed, it is written to a uniquely named temporary file that is deleted
		as soon as netsh finishes, because the XML may contain a plaintext network key.
		Throws a terminating error if the profile could not be added, so callers can use try/catch.
	.PARAMETER ProfileXml
		The WLAN profile XML as a string.
	.PARAMETER Path
		Path to a WLAN profile XML file.
	.PARAMETER User
		All (default) makes the profile available to every user on this computer.
		Current makes it available to the current user only.
	.EXAMPLE
		Add-WiFiProfile -Path "C:\IT\Wi-Fi-OfficeWifi.xml"
		Adds the exported OfficeWifi profile for all users.
	.EXAMPLE
		Add-WiFiProfile -ProfileXml $Xml -User Current
		Adds the profile in $Xml for the current user only.
	.NOTES
		Used by Connect-Wifi and Import-WiFiProfiles.
		Adding all-user profiles normally requires administrative privileges.
	#>
	[CmdletBinding(DefaultParameterSetName = 'Xml')]
	param(
		[Parameter(Mandatory = $true, ParameterSetName = 'Xml')]
		[ValidateNotNullOrEmpty()]
		[string]$ProfileXml,

		[Parameter(Mandatory = $true, ParameterSetName = 'Path')]
		[ValidateNotNullOrEmpty()]
		[string]$Path,

		[ValidateSet('All', 'Current')]
		[string]$User = 'All'
	)

	if ($PSCmdlet.ParameterSetName -eq 'Path') {
		if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
			throw "File not found: $Path"
		}
		$profileFile = (Resolve-Path -LiteralPath $Path).ProviderPath
		$ProfileXml = [System.IO.File]::ReadAllText($profileFile)
	}

	# Parse with DTD processing off so a crafted file cannot expand entities or reach external resources
	$readerSettings = New-Object System.Xml.XmlReaderSettings
	$readerSettings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
	$readerSettings.XmlResolver = $null
	$xmlDoc = New-Object System.Xml.XmlDocument
	$xmlDoc.XmlResolver = $null
	$reader = [System.Xml.XmlReader]::Create((New-Object System.IO.StringReader($ProfileXml)), $readerSettings)
	try {
		$xmlDoc.Load($reader)
	} catch {
		throw "The WiFi profile is not valid XML: $($_.Exception.Message)"
	} finally {
		$reader.Dispose()
	}

	if ($xmlDoc.DocumentElement.LocalName -ne 'WLANProfile') {
		throw "The XML is not a WLAN profile (root element is '$($xmlDoc.DocumentElement.LocalName)', expected 'WLANProfile')."
	}
	$nameNode = $xmlDoc.DocumentElement.SelectSingleNode("*[local-name()='name']")
	if (-not $nameNode -or [string]::IsNullOrWhiteSpace($nameNode.InnerText)) {
		throw "The WLAN profile has no <name> element."
	}
	$profileName = $nameNode.InnerText

	$tempProfileXML = $null
	try {
		if ($PSCmdlet.ParameterSetName -eq 'Xml') {
			# Drop any XML declaration (it may claim UTF-16) and write UTF-8 without BOM for netsh
			if ($xmlDoc.FirstChild -is [System.Xml.XmlDeclaration]) {
				[void]$xmlDoc.RemoveChild($xmlDoc.FirstChild)
			}
			$tempProfileXML = Join-Path -Path $env:TEMP -ChildPath ("WiFiProfile-" + [guid]::NewGuid().ToString('N') + ".xml")
			$Utf8NoBom = New-Object System.Text.UTF8Encoding $false
			[System.IO.File]::WriteAllText($tempProfileXML, $xmlDoc.OuterXml, $Utf8NoBom)
			$profileFile = $tempProfileXML
		}

		Write-Verbose "Running: netsh wlan add profile filename=`"$profileFile`" user=$($User.ToLower())"
		$addResult = & netsh wlan add profile filename="$profileFile" user=$($User.ToLower()) 2>&1
		$addExitCode = $LASTEXITCODE
		$addResultString = ($addResult | Out-String).Trim()
	} finally {
		if ($tempProfileXML -and (Test-Path -LiteralPath $tempProfileXML)) {
			Remove-Item -LiteralPath $tempProfileXML -Force -ErrorAction SilentlyContinue
		}
	}

	# netsh exit codes are unreliable, so also check the text. The profile name is removed first
	# so a network called e.g. "ErrorFree" is not mistaken for a failure.
	$outputWithoutName = $addResultString -replace [regex]::Escape($profileName), ''
	if ($addExitCode -ne 0 -or $outputWithoutName -match 'is not valid|error|fail|denied') {
		$isElevated = ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
		$hint = if ($User -eq 'All' -and -not $isElevated) { " Try again from an elevated session, or use -User Current." } else { "" }
		throw "Failed to add WiFi profile '$profileName': $addResultString$hint"
	}

	Write-Host "WiFi profile '$profileName' added." -ForegroundColor Green
}

# SIG # Begin signature block
# MIIoCgYJKoZIhvcNAQcCoIIn+zCCJ/cCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCD5AxRWxG9ykKJo
# 5qDclVO9H/waGgu3fAZ7SYMZa+gFYKCCIRYwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# IOzoC73aMHrGwZTtX6ofRiXdHROf9H5cF7LTC0Wq2mfJMA0GCSqGSIb3DQEBAQUA
# BIICAJiwwwZbxPMyX0mfgbvS2gQyRlyEky19Wz5R3VJo1Nal09/oIFCYNB7YZLOj
# XAkcJFwaK1O8m3zzmn2cdWfwaCmR/kgGQxGN5kY0Huwj6LDyAlGa18dU4+Hu+JKy
# KFjG4SPpVYyRM2hmcjNUE7wSgaM+YFnbH4mCJ7woxtxSkQspSYG7b/BCa1vf8N27
# auMaTIMFqx9naO+WacDgzYiD8nRy948yNDDOCH7qaALH4PjrLN5jCiJpLXv2e0Ku
# 4OfnJSrwBdtJdNrysG87rTUD9EXdeuRiKRhwC1y3iDvRV3XioMV89yPHHkSZ8/jr
# j+SELao+lrEIbpEpuSQuVBXvt+Q/MjKjZd4XoEib7v2cQAcfsKnHTexnADa4Tbt+
# /A9djlaNVn4f5zgFWkmchvOSRD7kNsBl9RVT6Pp8fYiaB68YnYBG9S3+uauhUjLT
# CSLPb9h8tsjBqAktmvo3A5p5aRJiZxTpdF1WCb2iac4zWFoG+pS7ABWuisyo4mcq
# e91n/tgloqesADPCetlc+MawIyqHaIeC0iJWLSsbH1gXQx8mvmp8Dh8VQPB4xYpA
# uaqcz6r6CTs0l7bT0JVYxA151Dn/nVlHlUOzjIxWZShP5snTwEkwnTQ0rOxldawg
# De4+nCzrUbQFw9YdYiUp7pXYH/c/VAjatBeXeFxn/UUZB0y/oYIDJjCCAyIGCSqG
# SIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRp
# Z2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVT
# dGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIY
# NTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJ
# KoZIhvcNAQkFMQ8XDTI2MTIwNjIwMzIyMFowLwYJKoZIhvcNAQkEMSIEIEt/YEoo
# otSvHCbxVOm/DJPX719/08ogG95vsoqyWlTDMA0GCSqGSIb3DQEBAQUABIICAIU9
# O7g32+DMFcHjlk153MnTpSsQtsPFiZFSMj15SrTnWuCBaMns9BTvD5m4duHFf2Su
# sCUJFwBZ2zqws3H/rJ/RIHmuOd98O+XT8ciZykyhkp/r5fOQ4rOn/I6mK6GwVvFg
# KyXociM2eXBgD8rOWuyY0nPlqe/QTghwdhITXfnuGkUlxRR0WNDrSQ+crbkmVmYY
# V5seMbPm+RkNWqlkgLVL0xvP26YUMXCwSkz/vmZ+/WAQSCnhBE2bntR1MPQ0Dyow
# sSyuU/v507yZcMCx0yjF+eIqk0p6kdUpfqf0LfJ6pmpRus3jObMP8J36TpoIjghy
# oybkhL+3Dd1ADrIBqLQlRV/HAf8tJs0D5FzR+xbSjEPj/OZvblKh6vPzU4dzgkSx
# 19NV68QnItHiWUF+9v5p48h3aWWHSTxuuHkYTXyMVl8EItQDc+49D9P+rMui34GC
# eVuginykWzUD7IsO0wmuvnI/QXcMtgfrqVjHnEl0QqGLkGkH05ZKbhjK6DEf9jGt
# aHSQNOq4sOxkKzjAiN6mX2b35qYCkhC2rrit5Kir0cRegkSbYukt97iKu2gAsMf6
# py0hIIItLMRe4O/08mezkAI8VccvHsFQEvyXuQ5kYJ1v9zQlMtpR4BYd3LDU8qlT
# cKT5p4YN2WtmQJReG1tQiYAaY5YMSBMWiVO20yNx
# SIG # End signature block
