Function Remove-ADStaleComputers {
	# Ask for the number of days without contact to disable a computer
	$disableDays = Read-Host -Prompt "Enter the number of days without contact to disable a computer (default: 180)"
	if (-not $disableDays) { $disableDays = 180 }

	# Ask for the number of days without contact to delete a computer
	$deleteDays = Read-Host -Prompt "Enter the number of days without contact to delete a computer (default: 365)"
	if (-not $deleteDays) { $deleteDays = 365 }

	# Get the cutoff dates for disabling and deleting computers
	$disableDate = (Get-Date).AddDays(-$disableDays)
	$deleteDate = (Get-Date).AddDays(-$deleteDays)

	# Get the list of computers that haven't been contacted since the cutoff dates
	$computersToDisable = Get-ADComputer -Filter { LastLogonTimeStamp -lt $disableDate -and Enabled -eq $true } -Properties LastLogonTimeStamp
	$computersToDelete = Get-ADComputer -Filter { LastLogonTimeStamp -lt $deleteDate -and Enabled -eq $false } -Properties LastLogonTimeStamp

	# Display the list of computers that will be disabled
	Write-Host "The following computers will be disabled:"
	$computersToDisable | Select-Object Name, @{Name = "LastLogonTimeStamp"; Expression = { [datetime]::FromFileTime($_.LastLogonTimeStamp).ToString("yyyy-MM-dd HH:mm:ss") } } | Format-Table

	# Display the list of computers that will be deleted
	Write-Host "The following computers will be deleted:"
	$computersToDelete | Select-Object Name, @{Name = "LastLogonTimeStamp"; Expression = { [datetime]::FromFileTime($_.LastLogonTimeStamp).ToString("yyyy-MM-dd HH:mm:ss") } } | Format-Table

	# Ask for confirmation before proceeding
	$confirm = Read-Host -Prompt "Do you want to proceed with disabling and deleting these computers? (y/n)"
	if ($confirm.ToLower() -ne 'y') {
		Write-Host "Operation cancelled."
		return
	}

	# Disable the computers
	foreach ($computer in $computersToDisable) {
		Disable-ADAccount -Identity $computer.SamAccountName
		Write-Host "Disabled computer: $($computer.Name)"
	}

	# Delete the computers from Active Directory
	foreach ($computer in $computersToDelete) {
		Remove-ADObject -Identity $computer.DistinguishedName -Recursive -Confirm:$false
		Write-Host "Deleted computer from Active Directory: $($computer.Name)"
	}
}

function Remove-ClaudeCode {
	<#
	.SYNOPSIS
		Signs out of Claude Code, and optionally removes its settings and the installation.
	.DESCRIPTION
		By default, signs the current user out: runs "claude auth logout", then deletes the
		user's .credentials.json if it is still there. Settings, session history and memory
		files are kept. Afterwards "claude auth status" is checked, and a warning is shown if
		Claude Code still finds a credential (for example ANTHROPIC_API_KEY in the environment).

		-Purge deletes the user's whole Claude Code configuration instead: the .claude folder
		(settings, session history, memory, credentials) and .claude.json. If CLAUDE_CONFIG_DIR
		points somewhere else, only the credentials file in that folder is removed.

		-AllUsers also signs out (and with -Purge, wipes) every other user profile on the
		machine. For other users the credentials file can only be deleted from disk;
		"claude auth logout" can only run as the signed-in user. Requires admin.

		-Full uninstalls the program (requires admin). It stops if Claude Code is running from
		$ITFolder\ClaudeCode, then removes that folder, its system PATH entry, the
		DISABLE_AUTOUPDATER managed setting added by Install-ClaudeCode, and any per-user
		native install in the current profile (or every profile with -AllUsers). -Full also
		wipes the current user's configuration, as -Purge does.

		Supports -WhatIf and -Confirm.
	.PARAMETER Full
		Completely uninstall Claude Code (requires admin).
	.PARAMETER Purge
		Delete settings, history and memory as well as credentials.
	.PARAMETER AllUsers
		Apply the sign-out (and -Purge or -Full cleanup) to every user profile (requires admin).
	.PARAMETER Force
		Skip the confirmation prompt for -Full and -AllUsers.
	.EXAMPLE
		Remove-ClaudeCode
		# Signs the current user out, keeping their settings
	.EXAMPLE
		Remove-ClaudeCode -Purge
		# Signs out and deletes the current user's Claude Code settings and history
	.EXAMPLE
		Remove-ClaudeCode -AllUsers -WhatIf
		# Shows which credentials files would be deleted across all profiles
	.EXAMPLE
		Remove-ClaudeCode -Full
		# Complete uninstall (admin required)
	.EXAMPLE
		Remove-ClaudeCode -Full -AllUsers -Purge -Force
		# Complete uninstall, wiping Claude Code data from every profile, without prompts
	.NOTES
		Run this when done using Claude Code on a client machine.
		Reference: https://code.claude.com/docs/en/setup#uninstall-claude-code
	#>
	[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
	param(
		[switch]$Full,
		[switch]$Purge,
		[switch]$AllUsers,
		[switch]$Force
	)

	$Paths = Get-ClaudeCodePath
	$ClaudeFolder = $Paths.ClaudeFolder

	if (($Full -or $AllUsers) -and -not (Test-IsAdmin)) {
		Write-Host "[!] Administrator privileges required for -Full or -AllUsers." -ForegroundColor Red
		Write-Host "    Run PowerShell as Administrator and try again, or run without them to sign out only yourself." -ForegroundColor Yellow
		return
	}

	if ($Full) {
		$Running = @(Get-Process -Name claude -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -like "$ClaudeFolder\*" })
		if ($Running.Count -gt 0) {
			Write-Host "[!] Claude Code is running from $ClaudeFolder (PID $($Running.Id -join ', '))." -ForegroundColor Red
			Write-Host "    Close every Claude Code session on this machine and try again." -ForegroundColor Yellow
			return
		}
	}

	if (($Full -or $AllUsers) -and -not $Force -and -not $WhatIfPreference) {
		$What = @()
		if ($Full) { $What += "uninstall Claude Code from this machine" }
		if ($AllUsers) {
			if ($Purge) { $What += "delete Claude Code settings, history and credentials from EVERY user profile" } else { $What += "delete Claude Code credentials from EVERY user profile" }
		}
		if (-not $PSCmdlet.ShouldContinue("This will $($What -join ' and ').", 'Remove Claude Code')) {
			Write-Host "Cancelled. Nothing was changed." -ForegroundColor Yellow
			return
		}
	}

	# Removes one file or folder, then checks it is really gone before reporting success.
	# Returns $null if there was nothing to remove (or -WhatIf), else $true or $false.
	$RemoveItem = {
		param([string]$Target, [string]$Label)
		if (-not (Test-Path -LiteralPath $Target)) { return $null }
		if (-not $PSCmdlet.ShouldProcess($Target, "Remove $Label")) { return $null }
		if (-not (Remove-DirectoryTree -Path $Target -Confirm:$false)) {
			Write-Host " [!] Could not remove $Label ($Target)" -ForegroundColor Red
			return $false
		}
		Write-Host " [OK] Removed $Label ($Target)" -ForegroundColor Green
		return $true
	}

	# Signs out (or with $DoPurge, wipes) one profile. Returns $true if anything was found.
	$ClearProfile = {
		param($ProfilePaths, [bool]$DoPurge, [string]$Who)
		$Results = @()
		$Results += & $RemoveItem $ProfilePaths.CredentialsFile "credentials for $Who"
		if ($DoPurge) {
			$Results += & $RemoveItem $ProfilePaths.DefaultConfigFolder ".claude folder for $Who"
			$Results += & $RemoveItem $ProfilePaths.ConfigJson ".claude.json for $Who"
			if ($ProfilePaths.ConfigFolder -ne $ProfilePaths.DefaultConfigFolder) {
				Write-Host " [-] CLAUDE_CONFIG_DIR points to $($ProfilePaths.ConfigFolder); only its credentials file was removed." -ForegroundColor Yellow
			}
		}
		return (@($Results | Where-Object { $null -ne $_ }).Count -gt 0)
	}

	Write-Host "`n=== Removing Claude Code ===" -ForegroundColor Cyan

	# Sign the current user out through the CLI first, while claude.exe is still here
	$LogoutExe = @($Paths.ClaudeExe, $Paths.UserBinExe) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
	if ($LogoutExe -and $PSCmdlet.ShouldProcess($env:USERNAME, 'claude auth logout')) {
		Write-Host "Running claude auth logout..." -ForegroundColor Gray
		try { & $LogoutExe auth logout 2>$null | Out-Host } catch { Write-Verbose "claude auth logout failed: $_" }
	}

	# Current user's credentials file
	$Found = & $ClearProfile $Paths $false $env:USERNAME
	if (-not $Found -and -not $WhatIfPreference) {
		Write-Host " [-] No Claude Code credentials left on disk for $env:USERNAME" -ForegroundColor Gray
	}

	# Check that Claude Code no longer finds a credential for this user. This runs before
	# any purge, since starting claude may recreate its configuration files.
	if ($LogoutExe -and -not $WhatIfPreference -and (Test-Path -LiteralPath $LogoutExe)) {
		try {
			$AuthJson = (& $LogoutExe auth status 2>$null | Out-String)
			if ($LASTEXITCODE -eq 0) {
				$Method = $null
				try { $Method = ($AuthJson | ConvertFrom-Json -ErrorAction Stop).authMethod } catch { }
				Write-Host " [!] Claude Code still finds a credential for $env:USERNAME (method: $Method)." -ForegroundColor Yellow
				Write-Host "     Check for ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or CLAUDE_CODE_OAUTH_TOKEN in the environment." -ForegroundColor Yellow
			} else {
				Write-Host " [OK] $env:USERNAME is signed out" -ForegroundColor Green
			}
		} catch {
			Write-Verbose "claude auth status failed: $_"
		}
	}

	# Then the rest of the current user's configuration
	if ($Purge -or $Full) {
		$null = & $ClearProfile $Paths $true $env:USERNAME
	}

	# Every other profile on the machine
	$OtherProfiles = @()
	if ($AllUsers) {
		$OtherProfiles = @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue |
			Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-' } |
			ForEach-Object { $_.GetValue('ProfileImagePath') } |
			Where-Object { $_ -and (Test-Path -LiteralPath $_) -and ($_.TrimEnd('\') -ne $env:USERPROFILE.TrimEnd('\')) })

		foreach ($ProfilePath in $OtherProfiles) {
			$Who = Split-Path -Path $ProfilePath -Leaf
			$ProfilePaths = Get-ClaudeCodePath -UserProfilePath $ProfilePath
			$null = & $ClearProfile $ProfilePaths ([bool]$Purge) $Who
		}
		Write-Host " [OK] Checked $($OtherProfiles.Count) other user profile(s)" -ForegroundColor Green
	}

	if ($Full) {
		$null = & $RemoveItem $ClaudeFolder 'program folder'

		if ($PSCmdlet.ShouldProcess('System PATH', "Remove $ClaudeFolder")) {
			if (Remove-PathEntry -Path $ClaudeFolder -Scope Machine -Confirm:$false) {
				Write-Host " [OK] Removed from system PATH" -ForegroundColor Green
			}
		}

		if ((Test-Path -LiteralPath $Paths.ManagedSettingsFile) -and $PSCmdlet.ShouldProcess($Paths.ManagedSettingsFile, 'Remove DISABLE_AUTOUPDATER')) {
			if (Set-ClaudeCodeAutoUpdate -State Enabled -Confirm:$false) {
				Write-Host " [OK] Removed DISABLE_AUTOUPDATER from managed settings" -ForegroundColor Green
			}
		}

		# Per-user native installs (the current profile, plus every profile with -AllUsers)
		foreach ($ProfilePath in (@($env:USERPROFILE) + $OtherProfiles)) {
			if ($PSCmdlet.ShouldProcess($ProfilePath, 'Remove per-user Claude Code install')) {
				$null = Remove-ClaudeCodeUserInstall -UserProfilePath $ProfilePath -Confirm:$false
			}
		}

		if ($WhatIfPreference) {
			Write-Host "`nWhatIf: nothing was removed." -ForegroundColor Gray
		} elseif (Test-Path -LiteralPath $ClaudeFolder) {
			Write-Host "`n[!] Uninstall incomplete: $ClaudeFolder is still present." -ForegroundColor Red
		} else {
			Write-Host "`nClaude Code completely uninstalled." -ForegroundColor Green
		}
	} else {
		if (Test-Path -LiteralPath $Paths.ClaudeExe) {
			Write-Host "`nSigned out. Program still installed for other users." -ForegroundColor Green
			Write-Host "For full uninstall, run: Remove-ClaudeCode -Full (as admin)" -ForegroundColor Gray
		} else {
			Write-Host "`nSigned out." -ForegroundColor Green
		}
	}
}

function Remove-ClaudeCodeUserInstall {
	<#
	.SYNOPSIS
		Removes a per-user native Claude Code install from a user profile.
	.DESCRIPTION
		The official installer puts claude.exe in %USERPROFILE%\.local\bin and its versions in
		%USERPROFILE%\.local\share\claude. Install-ClaudeCode copies claude.exe to the
		system-wide folder and then calls this to remove the per-user copy, and
		Remove-ClaudeCode -Full calls it during uninstall. Older per-user locations
		(%LOCALAPPDATA%\Programs\claude-code and the WindowsApps claude.exe) are removed too.

		If removing claude.exe leaves .local\bin empty, the folder is removed and, for the
		current user, its entry is removed from the user PATH. Settings and credentials are
		not touched.
	.PARAMETER UserProfilePath
		Profile folder to clean. Defaults to the current user's profile.
	.EXAMPLE
		Remove-ClaudeCodeUserInstall
	.EXAMPLE
		Remove-ClaudeCodeUserInstall -UserProfilePath 'C:\Users\jsmith'
	.OUTPUTS
		System.Boolean. $true if everything found was removed.
	#>
	[CmdletBinding(SupportsShouldProcess = $true)]
	[OutputType([bool])]
	param(
		[ValidateNotNullOrEmpty()]
		[string]$UserProfilePath = $env:USERPROFILE
	)

	$Paths = Get-ClaudeCodePath -UserProfilePath $UserProfilePath
	$AllRemoved = $true

	foreach ($Item in @($Paths.UserBinExe, $Paths.UserShareFolder, $Paths.LegacyUserFolder, $Paths.LegacyUserExe)) {
		if (-not (Test-Path -LiteralPath $Item)) { continue }
		if (-not $PSCmdlet.ShouldProcess($Item, 'Remove')) { continue }
		if (-not (Remove-DirectoryTree -Path $Item -Confirm:$false)) {
			Write-Host " [!] Could not remove $Item" -ForegroundColor Red
			$AllRemoved = $false
		} else {
			Write-Verbose "Removed $Item"
		}
	}

	# Drop ~\.local\bin if claude.exe was the only thing in it
	$BinFolder = $Paths.UserBinFolder
	if ((Test-Path -LiteralPath $BinFolder) -and -not (Get-ChildItem -LiteralPath $BinFolder -Force -ErrorAction SilentlyContinue)) {
		if ($PSCmdlet.ShouldProcess($BinFolder, 'Remove empty folder')) {
			Remove-Item -LiteralPath $BinFolder -Force -ErrorAction SilentlyContinue
		}
	}

	# The user PATH lives in HKCU, so only the current user's can be cleaned here
	if ($Paths.IsCurrentUser -and -not (Test-Path -LiteralPath $BinFolder)) {
		$null = Remove-PathEntry -Path $BinFolder -Scope User
	}

	return $AllRemoved
}

function Remove-CommandHistory {
	<#
	.SYNOPSIS
		Removes recent or matching commands from PowerShell and PSReadLine history.
	.DESCRIPTION
		Removes commands from the session history (Get-History), the PSReadLine up-arrow
		history, and the saved PSReadLine history file. Any command that mentions
		Remove-CommandHistory is removed too, so the search text does not stay in the file.
		The command that is currently running is still added to Get-History after it ends;
		that copy is in memory only and is gone when the window closes.

		This is not a forensic wipe. Transcripts, script block logs (event ID 4104), EDR or
		RMM logs, other open PowerShell windows and disk remnants can still hold the text.
		If a real password or key was typed, rotate it.
	.PARAMETER Last
		Number of most recent commands to remove, not counting this one. Default is 1.
	.PARAMETER Pattern
		Removes every command containing this text. Literal and case-insensitive, not a
		wildcard or regex. Also cleans other hosts' history files (such as VS Code) that are
		in the same folder.
	.EXAMPLE
		Remove-CommandHistory
		Removes the previous command.
	.EXAMPLE
		Remove-CommandHistory -Last 3 -WhatIf
		Shows the last three commands that would be removed, without removing them.
	.EXAMPLE
		Remove-CommandHistory -Pattern "P@ssw0rd"
		Removes every command containing that text.
	#>
	[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Last')]
	param(
		[Parameter(ParameterSetName = 'Last', Position = 0)]
		[ValidateRange(1, 10000)]
		[int]$Last = 1,

		[Parameter(ParameterSetName = 'Pattern', Mandatory = $true)]
		[ValidateNotNullOrEmpty()]
		[string]$Pattern
	)

	$Self = 'Remove-CommandHistory'
	$ByPattern = $PSCmdlet.ParameterSetName -eq 'Pattern'
	$Targets = @()

	# Returns the positions in $Commands that should be removed
	function Find-HistoryIndex {
		param([string[]]$Commands)
		$Pending = [System.Collections.ArrayList]@($Targets)
		for ($i = $Commands.Count - 1; $i -ge 0; $i--) {
			$Text = $Commands[$i] -replace "`r", ''
			if ($Text.IndexOf($Self, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
				$i
			} elseif ($ByPattern) {
				if ($Text.IndexOf($Pattern, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $i }
			} else {
				# Each target removes only its most recent occurrence
				$Match = $Pending.IndexOf($Text)
				if ($Match -ge 0) {
					$Pending.RemoveAt($Match)
					$i
				}
			}
		}
	}

	# A history file stores a multi-line command as lines ending in a backtick
	function Read-HistoryEntry {
		param([string]$Path)
		$Buffer = New-Object System.Collections.ArrayList
		foreach ($Line in [System.IO.File]::ReadAllLines($Path)) {
			if ($Line.EndsWith('`')) {
				[void]$Buffer.Add($Line.Substring(0, $Line.Length - 1))
			} else {
				[void]$Buffer.Add($Line)
				$Buffer -join "`n"
				$Buffer.Clear()
			}
		}
		if ($Buffer.Count) { $Buffer -join "`n" }
	}

	# Returns $Items without the positions listed in $Index
	function Select-HistorySurvivor {
		param([string[]]$Items, [int[]]$Index)
		$Skip = New-Object 'System.Collections.Generic.HashSet[int]'
		foreach ($i in $Index) { [void]$Skip.Add($i) }
		for ($i = 0; $i -lt $Items.Count; $i++) {
			if (-not $Skip.Contains($i)) { $Items[$i] }
		}
	}

	$HistoryPath = $null
	$MemoryItems = @()
	if (Get-Module -Name PSReadLine) {
		$HistoryPath = (Get-PSReadLineOption).HistorySavePath
		try {
			$MemoryItems = @([Microsoft.PowerShell.PSConsoleReadLine]::GetHistoryItems() | ForEach-Object { $_.CommandLine })
		} catch {
			Write-Warning "Unable to read the PSReadLine in-memory history: $($_.Exception.Message)"
		}
	} else {
		Write-Warning "PSReadLine is not loaded. Its history file is only cleaned if found in the default location."
		if ($env:APPDATA) {
			$HistoryPath = Join-Path $env:APPDATA "Microsoft\Windows\PowerShell\PSReadLine\$($Host.Name)_history.txt"
		}
	}

	if (-not $ByPattern) {
		# Pick the commands from this window first, so other windows sharing the file are not hit
		$Source = $MemoryItems
		if (-not $Source.Count -and $HistoryPath -and (Test-Path -LiteralPath $HistoryPath)) {
			$Source = @(Read-HistoryEntry -Path $HistoryPath)
		}
		if (-not $Source.Count) { $Source = @(Get-History | ForEach-Object { $_.CommandLine }) }
		$Targets = @($Source | ForEach-Object { $_ -replace "`r", '' } |
				Where-Object { $_.IndexOf($Self, [StringComparison]::OrdinalIgnoreCase) -lt 0 } |
				Select-Object -Last $Last)
		if ($WhatIfPreference) { $Targets | ForEach-Object { Write-Host "Would remove: $_" -ForegroundColor Yellow } }
	}

	# Saved history files
	$Files = @($HistoryPath)
	if ($ByPattern -and $HistoryPath) {
		$Files += (Get-ChildItem -LiteralPath (Split-Path -Path $HistoryPath -Parent) -Filter '*_history.txt' -File -ErrorAction SilentlyContinue).FullName
	}
	$Files = @($Files | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)

	# Snapshot the files before touching memory, because rebuilding memory appends to the history file
	$Rewrites = @()
	$MemoryDrop = @(Find-HistoryIndex -Commands $MemoryItems)
	$RebuildMemory = $MemoryDrop.Count -and $PSCmdlet.ShouldProcess('PSReadLine in-memory history', "Remove $($MemoryDrop.Count) command(s)")
	foreach ($File in $Files) {
		try {
			$Entries = @(Read-HistoryEntry -Path $File)
			$FileDrop = @(Find-HistoryIndex -Commands $Entries)
			# The active file must be rewritten after a rebuild even if it holds no match
			$Restore = $RebuildMemory -and $File -eq $HistoryPath
			if ($FileDrop.Count -and -not $PSCmdlet.ShouldProcess($File, "Remove $($FileDrop.Count) command(s)")) { $FileDrop = @() }
			if (-not $FileDrop.Count -and -not $Restore) { continue }
			$Lines = [string[]]@(Select-HistorySurvivor -Items $Entries -Index $FileDrop |
					ForEach-Object { $_ -replace "`n", "``$([Environment]::NewLine)" })
			$Rewrites += [PSCustomObject]@{ Path = $File; Lines = $Lines; Removed = $FileDrop.Count }
		} catch {
			Write-Host "Failed to read ${File}: $($_.Exception.Message)" -ForegroundColor Red
			# Without a snapshot of the active file, a rebuild would leave duplicate entries in it
			if ($File -eq $HistoryPath) { $RebuildMemory = $false }
		}
	}

	# PSReadLine up-arrow history can only be cleared and rebuilt
	if ($RebuildMemory) {
		[Microsoft.PowerShell.PSConsoleReadLine]::ClearHistory()
		foreach ($Item in (Select-HistorySurvivor -Items $MemoryItems -Index $MemoryDrop)) {
			[Microsoft.PowerShell.PSConsoleReadLine]::AddToHistory($Item)
		}
		Write-Host "Removed $($MemoryDrop.Count) command(s) from PSReadLine memory" -ForegroundColor Green
	}

	foreach ($Rewrite in $Rewrites) {
		try {
			[System.IO.File]::WriteAllLines($Rewrite.Path, $Rewrite.Lines, (New-Object System.Text.UTF8Encoding($false)))
			if ($Rewrite.Removed) { Write-Host "Removed $($Rewrite.Removed) command(s) from $($Rewrite.Path)" -ForegroundColor Green }
		} catch {
			Write-Host "Failed to clean $($Rewrite.Path): $($_.Exception.Message)" -ForegroundColor Red
		}
	}

	# Session history
	$Session = @(Get-History)
	$SessionDrop = @(Find-HistoryIndex -Commands @($Session | ForEach-Object { $_.CommandLine }))
	if ($SessionDrop.Count -and $PSCmdlet.ShouldProcess('session history', "Remove $($SessionDrop.Count) command(s)")) {
		Clear-History -Id $Session[$SessionDrop].Id
		Write-Host "Removed $($SessionDrop.Count) command(s) from session history" -ForegroundColor Green
	}
}

Function Remove-DirectoryTree {
	<#
	.SYNOPSIS
		Deletes a file or folder tree without following junctions or symbolic links.
	.DESCRIPTION
		Windows PowerShell 5.1's Remove-Item -Recurse can follow a directory junction and
		delete the contents of the folder it points to. When an administrator cleans up a
		folder a standard user can write to (another user's profile, or a folder under
		$ITFolder), that user could plant a junction to a system folder and have it wiped.

		This walks the tree itself. A junction or symbolic link is removed as a link (a
		non-recursive delete), and whatever it points to is never entered. Read-only folders
		and files are made writable so they can be deleted.
	.PARAMETER Path
		File or folder to delete.
	.EXAMPLE
		Remove-DirectoryTree -Path "$env:USERPROFILE\.claude"
	.EXAMPLE
		if (-not (Remove-DirectoryTree -Path 'C:\IT\ClaudeCode')) { Write-Host "Could not remove it." -ForegroundColor Red }
	.OUTPUTS
		System.Boolean. $true if the path no longer exists.
	#>
	[CmdletBinding(SupportsShouldProcess = $true)]
	[OutputType([bool])]
	param(
		[Parameter(Mandatory = $true)]
		[ValidateNotNullOrEmpty()]
		[string]$Path
	)

	if (-not (Test-Path -LiteralPath $Path)) { return $true }
	if (-not $PSCmdlet.ShouldProcess($Path, 'Remove without following links')) { return $false }

	$ReparsePoint = [System.IO.FileAttributes]::ReparsePoint
	$ReadOnly = [System.IO.FileAttributes]::ReadOnly

	function Remove-TreeNode {
		param([System.IO.FileSystemInfo]$Node)
		$IsLink = (($Node.Attributes -band $ReparsePoint) -eq $ReparsePoint)
		try {
			if (-not $IsLink -and (($Node.Attributes -band $ReadOnly) -eq $ReadOnly)) {
				$Node.Attributes = $Node.Attributes -bxor $ReadOnly
			}
			if ($Node -is [System.IO.DirectoryInfo]) {
				if (-not $IsLink) {
					foreach ($Child in @($Node.GetFileSystemInfos())) { Remove-TreeNode -Node $Child }
				}
				# Non-recursive: for a junction or directory symbolic link this removes only the link
				[System.IO.Directory]::Delete($Node.FullName, $false)
			} else {
				[System.IO.File]::Delete($Node.FullName)
			}
		} catch {
			Write-Verbose "Could not remove $($Node.FullName): $_"
		}
	}

	Remove-TreeNode -Node (Get-Item -LiteralPath $Path -Force)
	return (-not (Test-Path -LiteralPath $Path))
}

Function Remove-DuplicateFiles {
	<#
	.SYNOPSIS
		Finds and removes duplicate files in a specified folder.
	.DESCRIPTION
		Scans a folder for files with identical content (by hash). Keeps the file
		with the shortest path and marks the rest for removal. By default, displays
		a list of duplicates with a summary of how many files and how much space
		would be freed, then prompts for confirmation before deleting.
	.PARAMETER Path
		The folder to scan for duplicates. Defaults to the current directory.
	.PARAMETER Recurse
		Scan subdirectories as well, deduplicating within each directory.
	.EXAMPLE
		Remove-DuplicateFiles -Path "C:\Users\John\Downloads"
		# Lists duplicates, shows summary, prompts before deleting.
	.EXAMPLE
		Remove-DuplicateFiles -Path "C:\Data" -Recurse
		# Scans all subdirectories under C:\Data.
	.EXAMPLE
		Remove-DuplicateFiles -Path "C:\Temp" -Confirm:$false
		# Deletes duplicates immediately without prompting.
	#>
	[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
	param (
		[string]$Path = $PWD.Path,
		[switch]$Recurse = $false
	)
	If (-not(Get-Command "Remove-PathForcefully" -ErrorAction SilentlyContinue)) { irm raw.githubusercontent.com/MauleTech/PWSH/refs/heads/main/LoadFunctions.txt | iex }

	Function Remove-DuplicateFilesInFolder {
		param (
			[parameter(Mandatory = $true)]
			[string]$FolderPath,
			[System.Management.Automation.PSCmdlet]$Cmdlet
		)

		$Hashes = Get-ChildItem -Path $FolderPath -File -Force -ErrorAction SilentlyContinue |
			Get-FileHash -ErrorAction SilentlyContinue
		$DuplicateGroups = $Hashes |
			Group-Object -Property Hash |
			Where-Object { $_.Count -gt 1 }

		If (-not $DuplicateGroups) {
			Write-Host "No duplicate files found in $FolderPath"
			return
		}

		# Build list of files to remove (keep shortest path from each group)
		$FilesToRemove = @()
		ForEach ($Group in $DuplicateGroups) {
			$Sorted = $Group.Group | Sort-Object { $_.Path.Length }
			$Keeping = $Sorted | Select-Object -First 1
			$Removing = $Sorted | Select-Object -Skip 1
			ForEach ($Item in $Removing) {
				$FileInfo = Get-Item -LiteralPath $Item.Path -Force -ErrorAction SilentlyContinue
				If (-not $FileInfo) { continue }
				$FilesToRemove += [PSCustomObject]@{
					Path       = $Item.Path
					Hash       = $Item.Hash
					SizeBytes  = $FileInfo.Length
					KeptFile   = $Keeping.Path
				}
			}
		}

		If ($FilesToRemove.Count -eq 0) {
			Write-Host "No duplicate files found in $FolderPath"
			return
		}

		# Display the list
		Write-Host "`n========================================" -ForegroundColor Cyan
		Write-Host "  Duplicate Files in: $FolderPath" -ForegroundColor Cyan
		Write-Host "========================================" -ForegroundColor Cyan

		ForEach ($File in $FilesToRemove) {
			$SizeStr = "{0,10:N2} KB" -f ($File.SizeBytes / 1KB)
			Write-Host "  REMOVE: " -ForegroundColor Red -NoNewline
			Write-Host $SizeStr -ForegroundColor White -NoNewline
			Write-Host "  $($File.Path)" -ForegroundColor Gray
			Write-Host "    KEEP: " -ForegroundColor Green -NoNewline
			Write-Host "$($File.KeptFile)" -ForegroundColor DarkGray
		}

		# Summary
		$TotalFiles = $FilesToRemove.Count
		$TotalBytes = ($FilesToRemove | Measure-Object -Property SizeBytes -Sum).Sum
		$TotalMB = [math]::Round($TotalBytes / 1MB, 2)

		Write-Host "`n----------------------------------------" -ForegroundColor DarkGray
		Write-Host "  Files to remove: " -NoNewline
		Write-Host "$TotalFiles" -ForegroundColor Yellow
		Write-Host "  Space to free:   " -NoNewline
		If ($TotalMB -ge 1) {
			Write-Host "$TotalMB MB" -ForegroundColor Yellow
		} Else {
			Write-Host "$([math]::Round($TotalBytes / 1KB, 2)) KB" -ForegroundColor Yellow
		}
		Write-Host "----------------------------------------" -ForegroundColor DarkGray

		# Confirmation via ShouldProcess (respects -Confirm:$false)
		If (-not $Cmdlet.ShouldProcess("$TotalFiles duplicate file(s) in $FolderPath ($TotalMB MB)", "Remove")) {
			return
		}

		# Delete
		$DeletedCount = 0
		$DeletedBytes = 0
		ForEach ($File in $FilesToRemove) {
			Try {
				Remove-PathForcefully -Path $File.Path
				$DeletedCount++
				$DeletedBytes += $File.SizeBytes
			} Catch {
				Write-Warning "Failed to remove: $($File.Path) - $($_.Exception.Message)"
			}
		}

		$FreedMB = [math]::Round($DeletedBytes / 1MB, 2)
		Write-Host "`nRemoved $DeletedCount duplicate file(s), freed $FreedMB MB." -ForegroundColor Green
	}

	If ($Recurse) {
		$Directories = @($Path) + @((Get-ChildItem -Path $Path -Directory -Recurse -Force -ErrorAction SilentlyContinue).FullName)
		ForEach ($Dir in $Directories) {
			Remove-DuplicateFilesInFolder -FolderPath $Dir -Cmdlet $PSCmdlet
		}
	} Else {
		Remove-DuplicateFilesInFolder -FolderPath $Path -Cmdlet $PSCmdlet
	}
}

Function Remove-ITS247InstallFolder {
	[Alias("Remove-PpkgInstallFolder")]
	[CmdletBinding()]
	param()
	Write-Host "Cleaning up install folders"
	Remove-PathForcefully -Path "$ITFolder\ITS247Agent"
	Remove-PathForcefully -Path "$ITFolder\PPKG"
	Remove-PathForcefully -Path "$ITFolder\Apps"
}

function Remove-OrphanedInstallerFiles {
    <#
    .SYNOPSIS
        Identifies and removes orphaned MSI/MSP files from the Windows Installer cache.

    .DESCRIPTION
        Compares files in C:\Windows\Installer against registry-registered packages.
        Files not registered are considered orphaned and removed by default.
        Displays associated product names where possible.

    .PARAMETER WhatIf
        Shows what would be deleted without actually removing files.

    .PARAMETER Verbose
        Shows detailed progress information.

    .EXAMPLE
        Remove-OrphanedInstallerFiles
        Deletes all orphaned installer files.

    .EXAMPLE
        Remove-OrphanedInstallerFiles -WhatIf
        Shows what would be deleted without removing anything.

    .NOTES
        Requires administrator privileges.
        Assumes backups exist for disaster recovery.
    #>

    [CmdletBinding(SupportsShouldProcess)]
    param()

    # Check for admin
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Write-Warning "This function requires administrator privileges. Please run as admin."
        return
    }

    function Get-MsiProductName {
        param([string]$MsiPath)

        try {
            $installer = New-Object -ComObject WindowsInstaller.Installer
            $database = $installer.GetType().InvokeMember(
                "OpenDatabase",
                [System.Reflection.BindingFlags]::InvokeMethod,
                $null, $installer, @($MsiPath, 0)
            )

            $query = "SELECT Value FROM Property WHERE Property = 'ProductName'"
            $view = $database.GetType().InvokeMember(
                "OpenView",
                [System.Reflection.BindingFlags]::InvokeMethod,
                $null, $database, @($query)
            )

            $view.GetType().InvokeMember("Execute", [System.Reflection.BindingFlags]::InvokeMethod, $null, $view, $null)
            $record = $view.GetType().InvokeMember("Fetch", [System.Reflection.BindingFlags]::InvokeMethod, $null, $view, $null)

            if ($record) {
                $productName = $record.GetType().InvokeMember("StringData", [System.Reflection.BindingFlags]::GetProperty, $null, $record, @(1))
                [System.Runtime.Interopservices.Marshal]::ReleaseComObject($record) | Out-Null
            }

            $view.GetType().InvokeMember("Close", [System.Reflection.BindingFlags]::InvokeMethod, $null, $view, $null)
            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($view) | Out-Null
            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($database) | Out-Null
            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($installer) | Out-Null

            return $productName
        } catch {
            return $null
        }
    }

    function Get-MspProductName {
        param([string]$MspPath)

        try {
            $installer = New-Object -ComObject WindowsInstaller.Installer
            $summaryInfo = $installer.GetType().InvokeMember(
                "SummaryInformation",
                [System.Reflection.BindingFlags]::GetProperty,
                $null, $installer, @($MspPath, 0)
            )

            $title = $summaryInfo.GetType().InvokeMember("Property", [System.Reflection.BindingFlags]::GetProperty, $null, $summaryInfo, @(2))

            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($summaryInfo) | Out-Null
            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($installer) | Out-Null

            return $title
        } catch {
            return $null
        }
    }

    # Build hashtable of registered packages with their product names
    Write-Verbose "Enumerating registered packages from registry..."
    $registeredPackages = @{}

    # Get products and their names
    $productBase = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products"
    Get-ChildItem $productBase -ErrorAction SilentlyContinue | ForEach-Object {
        $installProps = Join-Path $_.PSPath "InstallProperties"

        if (Test-Path $installProps) {
            $props = Get-ItemProperty $installProps -ErrorAction SilentlyContinue
            $localPkg = $props.LocalPackage
            $displayName = $props.DisplayName

            if ($localPkg) {
                $registeredPackages[$localPkg.ToLower()] = @{
                    Path = $localPkg
                    ProductName = $displayName
                    Type = "Product"
                }
            }
        }
    }

    # Get patches
    $patchBase = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Patches"
    Get-ChildItem $patchBase -ErrorAction SilentlyContinue | ForEach-Object {
        $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        $localPkg = $props.LocalPackage
        $displayName = $props.DisplayName

        if ($localPkg) {
            $registeredPackages[$localPkg.ToLower()] = @{
                Path = $localPkg
                ProductName = $displayName
                Type = "Patch"
            }
        }
    }

    Write-Verbose "Found $($registeredPackages.Count) registered packages"

    # Get all installer files
    Write-Verbose "Scanning C:\Windows\Installer..."
    $installerFiles = Get-ChildItem "C:\Windows\Installer\*.msi", "C:\Windows\Installer\*.msp" -ErrorAction SilentlyContinue

    # Separate into registered and orphaned
    $orphanedFiles = @()
    $registeredFiles = @()

    foreach ($file in $installerFiles) {
        $filePath = $file.FullName.ToLower()

        if ($registeredPackages.ContainsKey($filePath)) {
            $info = $registeredPackages[$filePath]
            $registeredFiles += [PSCustomObject]@{
                Name = $file.Name
                FullName = $file.FullName
                SizeMB = [math]::Round($file.Length / 1MB, 2)
                ProductName = $info.ProductName
                Type = $info.Type
                Status = "Registered"
            }
        } else {
            # Orphaned - try to extract product name from the file itself
            $productName = $null
            if ($file.Extension -eq ".msi") {
                $productName = Get-MsiProductName -MsiPath $file.FullName
            } elseif ($file.Extension -eq ".msp") {
                $productName = Get-MspProductName -MspPath $file.FullName
            }

            $orphanedFiles += [PSCustomObject]@{
                Name = $file.Name
                FullName = $file.FullName
                SizeMB = [math]::Round($file.Length / 1MB, 2)
                ProductName = if ($productName) { $productName } else { "(Unknown)" }
                Type = if ($file.Extension -eq ".msi") { "Product" } else { "Patch" }
                Status = "Orphaned"
            }
        }
    }

    # Display summary
    Write-Host "`n========================================" -ForegroundColor Cyan
    Write-Host "  Windows Installer Cache Analysis" -ForegroundColor Cyan
    Write-Host "========================================" -ForegroundColor Cyan

    $totalFiles = $installerFiles.Count
    $totalSizeMB = [math]::Round(($installerFiles | Measure-Object Length -Sum).Sum / 1MB, 2)
    $orphanedSizeMB = [math]::Round(($orphanedFiles | Measure-Object SizeMB -Sum).Sum, 2)
    $registeredSizeMB = [math]::Round(($registeredFiles | Measure-Object SizeMB -Sum).Sum, 2)

    Write-Host "`nTotal files in Installer folder: " -NoNewline
    Write-Host "$totalFiles" -ForegroundColor Yellow -NoNewline
    Write-Host " ($totalSizeMB MB)"

    Write-Host "Registered (in use):             " -NoNewline
    Write-Host "$($registeredFiles.Count)" -ForegroundColor Green -NoNewline
    Write-Host " ($registeredSizeMB MB)"

    Write-Host "Orphaned (safe to remove):       " -NoNewline
    Write-Host "$($orphanedFiles.Count)" -ForegroundColor Red -NoNewline
    Write-Host " ($orphanedSizeMB MB)"

    if ($orphanedFiles.Count -eq 0) {
        Write-Host "`nNo orphaned files found. Nothing to clean up." -ForegroundColor Green
        return
    }

    # Display orphaned files with product names
    Write-Host "`n----------------------------------------" -ForegroundColor DarkGray
    Write-Host "  Orphaned Files to Remove" -ForegroundColor Yellow
    Write-Host "----------------------------------------" -ForegroundColor DarkGray

    $orphanedFiles | Sort-Object SizeMB -Descending | ForEach-Object {
        $sizeStr = "{0,8:N2} MB" -f $_.SizeMB
        $typeStr = if ($_.Type -eq "Product") { "[MSI]" } else { "[MSP]" }

        Write-Host "  $typeStr " -ForegroundColor DarkCyan -NoNewline
        Write-Host $sizeStr -ForegroundColor White -NoNewline
        Write-Host "  $($_.Name)" -ForegroundColor Gray -NoNewline
        Write-Host "  ->  " -ForegroundColor DarkGray -NoNewline
        Write-Host $_.ProductName -ForegroundColor Cyan
    }

    Write-Host "`n----------------------------------------" -ForegroundColor DarkGray

    # Process deletions
    $deletedCount = 0
    $deletedSize = 0
    $failedCount = 0

    if ($WhatIfPreference) {
        Write-Host "`n[WhatIf] Would delete $($orphanedFiles.Count) files, freeing $orphanedSizeMB MB" -ForegroundColor Magenta
    } else {
        Write-Host "`nDeleting orphaned files..." -ForegroundColor Yellow

        foreach ($file in $orphanedFiles) {
            if ($PSCmdlet.ShouldProcess($file.FullName, "Delete")) {
                try {
                    Remove-Item -Path $file.FullName -Force -ErrorAction Stop
                    $deletedCount++
                    $deletedSize += $file.SizeMB
                    Write-Verbose "Deleted: $($file.Name)"
                } catch {
                    $failedCount++
                    Write-Warning "Failed to delete $($file.Name): $($_.Exception.Message)"
                }
            }
        }

        Write-Host "`n========================================" -ForegroundColor Cyan
        Write-Host "  Cleanup Complete" -ForegroundColor Cyan
        Write-Host "========================================" -ForegroundColor Cyan
        Write-Host "Files deleted:  " -NoNewline
        Write-Host $deletedCount -ForegroundColor Green
        Write-Host "Space freed:    " -NoNewline
        Write-Host "$([math]::Round($deletedSize, 2)) MB" -ForegroundColor Green

        if ($failedCount -gt 0) {
            Write-Host "Failed:         " -NoNewline
            Write-Host $failedCount -ForegroundColor Red
        }
    }

    Write-Host ""
}

Function Remove-PathEntry {
	<#
	.SYNOPSIS
		Removes a folder from the system or user PATH without breaking other entries.
	.DESCRIPTION
		Reads PATH straight from the registry without expanding it, so other entries keep
		their %VARIABLE% references, removes every entry matching the folder (compared
		case-insensitively, ignoring a trailing backslash, with variables expanded), and
		writes it back as REG_EXPAND_SZ. Empty entries are dropped. Running programs are
		notified, and the folder is removed from the current session's PATH too.
	.PARAMETER Path
		Folder to remove.
	.PARAMETER Scope
		Machine (default, needs admin) or User.
	.EXAMPLE
		Remove-PathEntry -Path 'C:\IT\ClaudeCode'
	.EXAMPLE
		Remove-PathEntry -Path "$env:USERPROFILE\.local\bin" -Scope User
	.OUTPUTS
		System.Boolean. $true if PATH was changed, $false if the folder was not in it.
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

	$Target = [Environment]::ExpandEnvironmentVariables($Path).TrimEnd('\')

	if ($Scope -eq 'Machine') {
		$Key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
	} else {
		$Key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
	}
	if (-not $Key) { throw "Could not open the $Scope environment key in the registry for writing." }

	$Changed = $false
	$Absent = $false
	try {
		$Raw = [string]$Key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
		$Entries = @($Raw -split ';' | Where-Object { $_.Trim() -ne '' })
		$Kept = @($Entries | Where-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -ne $Target })
		if ($Kept.Count -eq $Entries.Count) {
			Write-Verbose "$Path is not in the $Scope PATH."
			$Absent = $true
		} elseif ($PSCmdlet.ShouldProcess("$Scope PATH", "Remove $Path")) {
			if ($Kept.Count -eq 0 -and $Scope -eq 'User') {
				$Key.DeleteValue('Path', $false)
			} else {
				$Key.SetValue('Path', ($Kept -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
			}
			$Changed = $true
		}
	} finally {
		$Key.Close()
	}

	if ($Changed) { Send-EnvironmentChangeBroadcast }

	# Current session (skipped under -WhatIf or when -Confirm was declined)
	if (-not ($Changed -or $Absent)) { return $false }
	$env:Path = ((@($env:Path -split ';') | Where-Object { $_.Trim() -ne '' -and $_.TrimEnd('\') -ne $Target }) -join ';')

	return $Changed
}

Function Remove-PathForcefully {
	param(
		[parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
		[Alias("FullName", "PSPath")]
		[string] $Path
	)
	process {
	<# the code below has been used from
		- https://blogs.technet.com/b/heyscriptingguy/archive/2013/10/19/weekend-scripter-use-powershell-and-pinvoke-to-remove-stubborn-files.aspx
	with inspiration from
		- http://www.leeholmes.com/blog/2009/02/17/moving-and-deleting-really-locked-files-in-powershell/
	and error handling from
		- https://blogs.technet.com/b/heyscriptingguy/archive/2013/06/25/use-powershell-to-interact-with-the-windows-api-part-1.aspx
	#>
	Add-Type -ErrorAction Ignore @'
		using System;
		using System.Text;
		using System.Runtime.InteropServices;

		public class Posh
		{
			public enum MoveFileFlags
			{
				MOVEFILE_DELAY_UNTIL_REBOOT = 0x00000004
			}

			[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
			static extern bool MoveFileEx(string lpExistingFileName, string lpNewFileName, MoveFileFlags dwFlags);

			public static bool MarkFileDelete (string sourcefile)
			{
				return MoveFileEx(sourcefile, null, MoveFileFlags.MOVEFILE_DELAY_UNTIL_REBOOT);
			}
		}
'@
	Function Remove-SubPath {
		param(
			[parameter(Mandatory = $true)]
			[string] $SubPath
		)
		$SubPath = (Resolve-Path -LiteralPath $SubPath -ErrorAction SilentlyContinue).ProviderPath
		If ($SubPath) {
			try {
				Remove-Item -LiteralPath $SubPath -Force -Recurse -ErrorAction Stop
				Write-Host -ForegroundColor Green -BackgroundColor Black "Deletion of $SubPath succeeded."
			}
			catch {
				$deleteResult = [Posh]::MarkFileDelete($SubPath)
				if ($deleteResult -eq $false) {
					throw ($Error[0]) # calls GetLastError
				}
				else {
					Write-Host -ForegroundColor Red -BackgroundColor Yellow "Deletion of ||$SubPath|| failed. Deleting at next boot."#`n$($_.Exception.Message)"
				}
			}
		}
	}
	If (Test-Path -LiteralPath $Path -Verbose) {
		# Fast path: try to delete everything in one shot
		try {
			Remove-Item -LiteralPath $Path -Force -Recurse -ErrorAction Stop
			Write-Host -ForegroundColor Green -BackgroundColor Black "Deletion of $Path succeeded."
		}
		catch {
			# Slow path: bulk delete failed (locked or protected files). Clean up what we can individually.
			Write-Host "Bulk delete of $Path failed: $($_.Exception.Message). Cleaning up individually..."
			$SubFiles = Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue
			$SubFolders = Get-ChildItem -LiteralPath $Path -Recurse -Force -Directory -ErrorAction SilentlyContinue
			If ($SubFiles -or $SubFolders) {
				$SubFiles | ForEach-Object { Remove-SubPath -SubPath $_.FullName }
				# Sort folders deepest-first so children are removed before parents
				$SubFolders | Sort-Object { $_.FullName.Length } -Descending | ForEach-Object { Remove-SubPath -SubPath $_.FullName }
				Remove-SubPath -SubPath $Path
			}
			Else {
				Remove-SubPath -SubPath $Path
			}
		}
	}
 Else {
		Write-Warning "$Path was not found."
	}
	}
	<#
	.SYNOPSIS
		Deletes all files and folders given immediately if they are not locked.
		If locked files are found, queues them up to be deleted upon next reboot.
		Recurse is assumed.
	.PARAMETER Path
		The file system path of the folder or file to be deleted.
	.EXAMPLE
		Remove-PathForcefully -Path "C:\Temp" # Deletes the folder C:\Temp and all files or folders within, queuing up any locked files for deletion on next reboot.
	#>
}

Function Remove-PinFromTaskbar {
	<#
	.SYNOPSIS
		Removes a taskbar pin that was added with Add-PinToTaskbar.
	.DESCRIPTION
		Removes the app's entry from the taskbar layout XML and saves the file, so Windows unpins it at the
		next sign-in. By default the matching Start Menu shortcut is deleted too. Use the same -User or
		-AllUsers choice that was used with Add-PinToTaskbar; with neither, the current user is targeted.

		When the last pin is removed, the layout file and the LockedStartLayout and StartLayoutFile policy
		values are removed as well. Microsoft does not document whether removing the policy itself unpins
		apps it already pinned, so remove pins one at a time while others remain if you need a clean unpin.
	.PARAMETER Name
		The same name that was given to Add-PinToTaskbar. Example: "MailCraft"
	.PARAMETER User
		Remove the pin for this account instead of the current user.
	.PARAMETER AllUsers
		Remove the pin from the all-users (machine) layout.
	.PARAMETER LayoutPath
		Use this layout XML file instead of the default in %ProgramData%\MauleTech.
	.PARAMETER KeepShortcut
		Leave the Start Menu shortcut in place.
	.EXAMPLE
		Remove-PinFromTaskbar -Name "MailCraft"
		Unpins MailCraft for the current user and deletes their MailCraft Start Menu shortcut.
	.EXAMPLE
		Remove-PinFromTaskbar -Name "MailCraft" -User "jsmith"
		Unpins MailCraft for jsmith.
	.EXAMPLE
		Remove-PinFromTaskbar -Name "MailCraft" -AllUsers -KeepShortcut
		Unpins MailCraft for all users but keeps the shortcut in Start.
	#>
	[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'CurrentUser')]
	param(
		[Parameter(Mandatory = $true)]
		[ValidateNotNullOrEmpty()]
		[string]$Name,

		[Parameter(Mandatory = $true, ParameterSetName = 'User')]
		[ValidateNotNullOrEmpty()]
		[string]$User,

		[Parameter(Mandatory = $true, ParameterSetName = 'AllUsers')]
		[switch]$AllUsers,

		[string]$LayoutPath,

		[switch]$KeepShortcut
	)

	if ($Name.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0) {
		Write-Host "The name '$Name' contains characters that are not allowed in a file name." -ForegroundColor Red
		return
	}

	$isElevated = ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
	if (-not $isElevated) {
		Write-Host "Remove-PinFromTaskbar must be run as administrator." -ForegroundColor Red
		return
	}

	try {
		$target = Get-TaskbarPinTarget -User $User -AllUsers:$AllUsers
	} catch {
		Write-Host $_.Exception.Message -ForegroundColor Red
		return
	}

	try {
		Write-Host "Removing '$Name' for: $($target.UserName)" -ForegroundColor Cyan
		if (-not $LayoutPath) { $LayoutPath = $target.LayoutPath }
		$LayoutPath = [System.IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($LayoutPath))
		$linkPathForXml = "$($target.XmlStartMenuDir)\$Name.lnk"
		$shortcutPath = Join-Path -Path $target.StartMenuDir -ChildPath "$Name.lnk"
		$policyKey = $target.PolicyKey

		if (-not (Test-Path -LiteralPath $LayoutPath -PathType Leaf)) {
			Write-Host "Layout file not found: $LayoutPath" -ForegroundColor Yellow
		} else {
			$readerSettings = New-Object System.Xml.XmlReaderSettings
			$readerSettings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
			$readerSettings.XmlResolver = $null
			$xml = New-Object System.Xml.XmlDocument
			$xml.XmlResolver = $null
			try {
				$reader = [System.Xml.XmlReader]::Create($LayoutPath, $readerSettings)
				try { $xml.Load($reader) } finally { $reader.Dispose() }
			} catch {
				Write-Host "Could not read the layout file '$LayoutPath': $($_.Exception.Message)" -ForegroundColor Red
				return
			}

			$nsMgr = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
			$nsMgr.AddNamespace('tb', 'http://schemas.microsoft.com/Start/2014/TaskbarLayout')
			$matched = @($xml.SelectNodes('//tb:DesktopApp', $nsMgr) | Where-Object { $_.GetAttribute('DesktopApplicationLinkPath') -ieq $linkPathForXml })

			if ($matched.Count -eq 0) {
				Write-Host "'$Name' is not in the taskbar layout." -ForegroundColor Yellow
			} else {
				foreach ($node in $matched) { [void]$node.ParentNode.RemoveChild($node) }
				$remaining = @($xml.SelectNodes('//tb:DesktopApp | //tb:UWA', $nsMgr)).Count

				if ($remaining -gt 0) {
					if ($PSCmdlet.ShouldProcess($LayoutPath, "Remove '$Name' from taskbar layout")) {
						$writerSettings = New-Object System.Xml.XmlWriterSettings
						$writerSettings.Indent = $true
						$writerSettings.Encoding = New-Object System.Text.UTF8Encoding($false)
						$writer = [System.Xml.XmlWriter]::Create($LayoutPath, $writerSettings)
						try { $xml.Save($writer) } finally { $writer.Dispose() }
						Write-Host "Removed '$Name' from the taskbar layout. It will be unpinned at the next sign-in." -ForegroundColor Green
					}
				} else {
					if ($PSCmdlet.ShouldProcess($LayoutPath, "Delete layout file and Start Layout policy (no pins left)")) {
						Remove-Item -LiteralPath $LayoutPath -Force
						$policy = Get-ItemProperty -LiteralPath $policyKey -ErrorAction SilentlyContinue
						if ($policy -and $policy.StartLayoutFile -and ([Environment]::ExpandEnvironmentVariables($policy.StartLayoutFile) -ieq $LayoutPath)) {
							Remove-ItemProperty -LiteralPath $policyKey -Name 'StartLayoutFile', 'LockedStartLayout' -ErrorAction SilentlyContinue
							Write-Host "Removed the Start Layout policy values." -ForegroundColor Green
						}
						Write-Host "That was the last pin, so the layout file was deleted. If the icon stays on the taskbar, unpin it by hand." -ForegroundColor Yellow
					}
				}
			}
		}

		if (-not $KeepShortcut -and (Test-Path -LiteralPath $shortcutPath)) {
			if ($PSCmdlet.ShouldProcess($shortcutPath, "Delete shortcut")) {
				Remove-Item -LiteralPath $shortcutPath -Force
				Write-Host "Deleted shortcut: $shortcutPath" -ForegroundColor Green
			}
		}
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

Function Remove-StaleObjects {
<#
	.SYNOPSIS
		Deletes files and folders older than a given number of days, or registers a
		scheduled task to do so on a recurring cadence.

	.DESCRIPTION
		Recursively removes items under the target directory whose LastWriteTime is
		older than the specified threshold. Empty folders left behind are also removed,
		and stubborn items are retried via Remove-PathForcefully.

		Pass -Schedule (Daily, Weekly, or Monthly) to skip the immediate cleanup and
		instead register a scheduled task that performs the same cleanup automatically.
		The task runs as SYSTEM, bootstraps the toolbox via ps.mauletech.com, and then
		invokes Remove-StaleObjects with the supplied targetDirectory and DaysOld.

	.PARAMETER targetDirectory
		The directory to clean (or to be cleaned on a schedule).

	.PARAMETER DaysOld
		Items with LastWriteTime older than this many days are removed.

	.PARAMETER Schedule
		Registers a scheduled task instead of running the cleanup now.
		Valid values: Daily, Weekly, Monthly.

	.PARAMETER Time
		Time of day the scheduled task should fire. Defaults to 3:00 AM.

	.PARAMETER DayOfWeek
		Day of the week for a Weekly schedule. Defaults to Sunday.

	.PARAMETER DayOfMonth
		Day of the month (1-28) for a Monthly schedule. Defaults to 1.
		Capped at 28 so the task fires in every month, including February.

	.PARAMETER TaskName
		Optional override for the scheduled task name. Defaults to a name derived
		from the target directory: "MauleTech Cleanup - <sanitized path>".

	.EXAMPLE
		Remove-StaleObjects -targetDirectory "C:\Temp" -DaysOld 30
		Cleans C:\Temp of items older than 30 days immediately.

	.EXAMPLE
		Remove-StaleObjects -targetDirectory "C:\Temp" -DaysOld 30 -Schedule Daily
		Registers a daily scheduled task at 3:00 AM that cleans C:\Temp.

	.EXAMPLE
		Remove-StaleObjects -targetDirectory "C:\Temp" -DaysOld 30 -Schedule Weekly -DayOfWeek Sunday -Time "2:00 AM"
		Registers a weekly scheduled task every Sunday at 2:00 AM.

	.EXAMPLE
		Remove-StaleObjects -targetDirectory "C:\Temp" -DaysOld 30 -Schedule Monthly -DayOfMonth 1
		Registers a monthly scheduled task on the 1st of each month.
#>
	[CmdletBinding(DefaultParameterSetName = 'RunNow')]
	param(
		[parameter(Mandatory = $true)]
		[string] $targetDirectory,
		[parameter(Mandatory = $true)]
		[Int] $DaysOld,
		[Parameter(Mandatory = $true, ParameterSetName = 'Schedule')]
		[ValidateSet('Daily', 'Weekly', 'Monthly')]
		[string] $Schedule,
		[Parameter(ParameterSetName = 'Schedule')]
		[DateTime] $Time = '3:00 AM',
		[Parameter(ParameterSetName = 'Schedule')]
		[ValidateSet('Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday')]
		[string] $DayOfWeek = 'Sunday',
		[Parameter(ParameterSetName = 'Schedule')]
		[ValidateRange(1, 28)]
		[int] $DayOfMonth = 1,
		[Parameter(ParameterSetName = 'Schedule')]
		[string] $TaskName
	)

	If ($PSCmdlet.ParameterSetName -eq 'Schedule') {
		$SafeName = ($targetDirectory -replace '[^A-Za-z0-9\-]', '_').Trim('_')
		If (-not $TaskName) {
			$TaskName = "MauleTech Cleanup - $SafeName"
		}

		$ScriptDir = Join-Path -Path $env:ProgramData -ChildPath 'MauleTech'
		$ScriptPath = Join-Path -Path $ScriptDir -ChildPath "Cleanup-$SafeName.ps1"
		$LogPath = Join-Path -Path $ScriptDir -ChildPath "Cleanup-$SafeName.log"
		New-Item -Path $ScriptDir -ItemType Directory -Force | Out-Null

		# Escape any single quotes so the embedded string literal stays well-formed.
		$EscapedDir = $targetDirectory.Replace("'", "''")
		$EscapedLog = $LogPath.Replace("'", "''")

		$ScriptBody = @"
`$ErrorActionPreference = 'Continue'
`$LogPath = '$EscapedLog'
If ((Test-Path -LiteralPath `$LogPath) -and (Get-Item -LiteralPath `$LogPath).Length -gt 5MB) {
	Move-Item -LiteralPath `$LogPath -Destination "`$LogPath.`$(Get-Date -Format 'yyyyMMdd_HHmmss').old" -Force
}
Start-Transcript -Path `$LogPath -Append -Force | Out-Null
try {
	[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
	Invoke-RestMethod -Uri 'https://ps.mauletech.com' -UseBasicParsing | Invoke-Expression
	Remove-StaleObjects -targetDirectory '$EscapedDir' -DaysOld $DaysOld
} catch {
	Write-Error `$_
}
Stop-Transcript | Out-Null
"@
		$ScriptBody | Out-File -FilePath $ScriptPath -Encoding ASCII -Force

		$Action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$ScriptPath`""

		Switch ($Schedule) {
			'Daily'  { $Trigger = New-ScheduledTaskTrigger -Daily -At $Time }
			'Weekly' { $Trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $DayOfWeek -At $Time }
			'Monthly' {
				$MonthlyClass = Get-CimClass -ClassName 'MSFT_TaskMonthlyTrigger' -Namespace 'Root/Microsoft/Windows/TaskScheduler'
				$Trigger = New-CimInstance -CimClass $MonthlyClass -Property @{
					DaysOfMonth   = [int]$DayOfMonth
					StartBoundary = (Get-Date $Time).ToString('s')
					Enabled       = $true
				} -ClientOnly
			}
		}

		$User = 'NT AUTHORITY\SYSTEM'
		$Description = "Removes items in '$targetDirectory' older than $DaysOld days."

		Try {
			Register-ScheduledTask -Action $Action -Trigger $Trigger -User $User -RunLevel Highest -TaskName $TaskName -Description $Description -Force | Out-Null
		} Catch {
			Write-Host "Failed to register scheduled task '$TaskName': $($_.Exception.Message)" -ForegroundColor Red
			Return
		}

		$NextRun = (Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue).NextRunTime
		$Message = "Scheduled task '$TaskName' registered."
		If ($NextRun) { $Message += " Next run: $NextRun" }
		Write-Host $Message -ForegroundColor Green
		Return
	}

	# PowerShell script to delete files or folders older than 30 days in a specific directory
	#$targetDirectory = "C:\Program Files (x86)\ITSPlatform\agentcore\download"
	#$DaysOld = 30
	$thresholdDate = (Get-Date).AddDays(-$DaysOld)
	
	If (! $(Test-Path -LiteralPath $targetDirectory -ErrorAction SilentlyContinue)) {
		Write-Warning "$targetDirectory does not exist."
		Break
	}
	# Recursively get all files and folders in the target directory
	$itemsToDelete = Get-ChildItem -LiteralPath $targetDirectory -Recurse -ErrorAction SilentlyContinue | Where-Object {
		$_.LastWriteTime -lt $thresholdDate
	}
	#$itemsToDelete.FullName
	#$itemsToDelete.Count
	foreach ($item in $itemsToDelete) {
		if ($item.PSIsContainer) {
			# If it's a folder, remove it recursively
			Remove-Item -LiteralPath $item.FullName -Recurse -Force -ErrorAction SilentlyContinue
			If ( $PSBoundParameters['Verbose'] -or $VerbosePreference -eq 'Continue' ) { Write-Verbose "Deleted folder: $($item.FullName)" }
		}
		else {
			# If it's a file, remove it
			Remove-Item -LiteralPath $item.FullName -Force -ErrorAction SilentlyContinue
			If ( $PSBoundParameters['Verbose'] -or $VerbosePreference -eq 'Continue' ) { Write-Verbose "Deleted file: $($item.FullName)" }
		}
	}

	# Get all empty folders recursively
	$emptyFolders = Get-ChildItem -LiteralPath $targetDirectory -Recurse -ErrorAction SilentlyContinue | Where-Object {
		$_.PSIsContainer -and @(Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue).Count -eq 0
	}

	foreach ($folder in $emptyFolders) {
		Remove-Item -LiteralPath $folder.FullName -Force -ErrorAction SilentlyContinue
		If ( $PSBoundParameters['Verbose'] -or $VerbosePreference -eq 'Continue' ) { Write-Host "Deleted empty folder: $($folder.FullName)" }
	}
	$itemsUnableToDelete = Get-ChildItem -LiteralPath $targetDirectory -Recurse -ErrorAction SilentlyContinue | Where-Object {
		$_.LastWriteTime -lt $thresholdDate
	}

	#Try again for stubborn items.
	ForEach ($StubbornItem in $itemsUnableToDelete) {
		Remove-PathForcefully -Path $StubbornItem.FullName -Verbose
	}

	# Get all empty folders recursively
	$emptyFolders = Get-ChildItem -LiteralPath $targetDirectory -Recurse -ErrorAction SilentlyContinue | Where-Object {
		$_.PSIsContainer -and @(Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue).Count -eq 0
	}

	foreach ($folder in $emptyFolders) {
		Remove-PathForcefully -Path $folder.FullName -Verbose
		If ( $PSBoundParameters['Verbose'] -or $VerbosePreference -eq 'Continue' ) { Write-Host "Deleted empty folder: $($folder.FullName)" }
	}
	$itemsUnableToDelete = Get-ChildItem -LiteralPath $targetDirectory -Recurse -ErrorAction SilentlyContinue | Where-Object {
		$_.LastWriteTime -lt $thresholdDate
	}

	$SuccessfulDelete = $(($itemsToDelete).Count - ($itemsUnableToDelete).Count)
	If ($SuccessfulDelete) {
		Write-Host "Removed $($SuccessfulDelete.Count) objects."
		Write-Host "Cleanup of the directory $targetDirectory complete!"
	}
 Else {
		Write-Host "No objects older then $DaysOld days were deleted from $targetDirectory."
	}
	If ($itemsUnableToDelete) {
		Write-Warning "$($($itemsUnableToDelete).count) objects were found but were not able to be deleted"
	}
}

Function Remove-StaleProfiles {
<#
	.SYNOPSIS
		Removes local user profiles that have had no activity within a given number of days or months.

	.DESCRIPTION
		Enumerates Win32_UserProfile and removes profiles considered stale. A profile is only
		removed when ALL of the following are true:
		  - The profile is not currently loaded.
		  - The profile is not a special system profile (systemprofile, LocalService, NetworkService).
		  - The profile path does not match ExcludePattern (default: 'Remote Support|admin').
		  - The profile was created before the staleness cutoff.
		  - No other ProfileList entry points at the same folder.
		  - The SID has no mounted registry hive and no logon session.
		  - The folder's NTUSER.DAT can be opened exclusively, proving nothing has it loaded.
		  - The most recent activity on the profile is older than the staleness cutoff.

		The four in-use tests run before any timestamp is consulted, because age is an argument
		about the past and those are about the present. Win32_UserProfile.Loaded alone is not
		enough: it describes one SID's hive at one instant, and it says nothing about a folder
		that a second ProfileList entry also claims. Two entries pointing at one folder is a
		routine repair artifact (an account deleted and recreated keeps the folder but gets a new
		SID, and the usual hand fix for a temporary profile is to repoint ProfileImagePath at the
		live folder), and the abandoned entry then ages out on its own timestamps while the
		current user is still working out of that folder.

		Activity is determined the way Windows itself has aged profiles since Windows 10 1809 and
		Server 2019: from the profile service's unload and cleanup-check timestamps stored under
		HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>. These values only
		change when the profile is genuinely unloaded or checked for cleanup, so Windows Update
		servicing and antivirus hive scans do not inflate them.

		LocalProfileLoadTime is NOT one of them. A load time newer than both of the others means
		the profile was loaded and never came back down: the session is still open, or the machine
		lost power mid-session. Microsoft's reference script (see .LINK) excludes it for that
		reason, noting that a winning load time "would most likely indicate profile currently
		loaded or machine crashed", and falls back to the NTUSER.DAT timestamp. Treating a load
		time as activity reports a user signed in continuously since that date as idle since that
		date, which deletes a profile that is in daily use. A load time inside the threshold is
		still proof of a recent sign-in, so it keeps the profile.

		Where the profile service timestamps are absent or describe an earlier session, activity
		falls back to the newest LastWriteTime found among the profile folder itself, its
		NTUSER.DAT registry hive, and its first-level subfolders (hidden folders such as AppData
		included). The fallback can be inflated by servicing activity, which errs toward keeping
		profiles.

		Win32_UserProfile.LastUseTime is deliberately not used as the activity signal because
		Windows servicing and antivirus scans update it, making profiles untouched for years
		appear recently used.

		Removal is performed with Remove-CimInstance, which deletes both the ProfileList registry
		entry and the profile folder. Files remaining afterwards are force-removed with
		Remove-PathForcefully only if the folder re-tests as idle; a folder still locked at that
		point is left alone, because Remove-PathForcefully deletes what it can and queues the rest
		for delete-on-reboot, which would destroy data belonging to whoever holds the lock.
		Profile registry entries whose folder no longer exists on disk are treated as orphans and
		removed. Profiles that cannot be assessed are left alone.

		Also removes that profile's per-user scheduled tasks. Windows suffixes the task name with
		the profile's SID for several tasks it creates automatically (OneDrive's Startup,
		Reporting, and Standalone Update tasks are the common ones); once the profile is gone
		these become orphaned entries that clutter Task Scheduler and can error on their next
		scheduled run.

		Deleting a profile permanently destroys any data stored only in that profile. Supports
		-WhatIf to preview, and prompts for confirmation on each profile when run interactively.
		Pass -Confirm:$false for unattended use. Requires an elevated (Administrator) session.
		Use caution on RDS/terminal servers where many profiles are expected.

	.PARAMETER Days
		Number of days without activity before a profile is considered stale.
		Defaults to 730 (2 years). Minimum 30 as a safety floor. Cannot be combined with -Months.

	.PARAMETER Months
		Number of calendar months without activity before a profile is considered stale.
		Minimum 1. Cannot be combined with -Days.

	.PARAMETER ExcludePattern
		Case-insensitive regular expression tested against each profile's LocalPath. Matching
		profiles are never touched. Defaults to 'Remote Support|admin'.

	.PARAMETER PassThru
		Outputs a result object for each assessed profile (ProfilePath, SID, LastActivity,
		ActivitySource, Action). Action is one of Removed, RemovedOrphan, Kept, InUse, Declined,
		Unreadable or Failed.

	.EXAMPLE
		Remove-StaleProfiles -WhatIf
		Previews which profiles would be removed using the default 730-day threshold.

	.EXAMPLE
		Remove-StaleProfiles -Months 18
		Interactively removes profiles with no activity in the last 18 months, prompting per profile.

	.EXAMPLE
		Remove-StaleProfiles -Days 365 -Confirm:$false
		Removes profiles idle for over a year without prompting. Suitable for RMM deployment.

	.EXAMPLE
		Remove-StaleProfiles -Days 365 -ExcludePattern 'Remote Support|admin|svc_' -Confirm:$false -PassThru
		Also protects service account profiles and returns result objects for logging.

	.LINK
		https://learn.microsoft.com/en-us/troubleshoot/windows-server/support-tools/scripts-to-retrieve-profile-age
#>
	[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Days')]
	param (
		[Parameter(ParameterSetName = 'Days')]
		[ValidateRange(30, 3650)]
		[int] $Days = 730,

		[Parameter(Mandatory = $true, ParameterSetName = 'Months')]
		[ValidateRange(1, 120)]
		[int] $Months,

		[ValidateNotNullOrEmpty()]
		[string] $ExcludePattern = 'Remote Support|admin',

		[switch] $PassThru
	)

	Function Convert-ProfileListTime {
		# ProfileList stores FILETIMEs as paired DWORDs. PowerShell reads DWORDs back as
		# signed Int32, so negative values must be restored to their unsigned bit pattern
		# before the two halves are recombined.
		param($High, $Low)
		If ($null -eq $High -or $null -eq $Low) { Return $null }
		$H = [Int64]$High
		If ($H -lt 0) { $H += 4294967296 }
		$L = [Int64]$Low
		If ($L -lt 0) { $L += 4294967296 }
		$FileTime = ($H -shl 32) -bor $L
		If ($FileTime -le 0) { Return $null }
		Try { Return [datetime]::FromFileTime($FileTime) } Catch { Return $null }
	}

	Function Test-ProfileFolderInUse {
		# Decides whether anyone is working out of a profile folder right now, without
		# trusting any bookkeeping that can be stale or can describe a different account.
		# A loaded profile holds an exclusive kernel lock on NTUSER.DAT, so if the hive
		# cannot be opened for exclusive read/write the folder is live no matter what
		# Win32_UserProfile.Loaded and the ProfileList timestamps say about it.
		# Returns $true when the folder is in use and $true when the answer cannot be
		# determined, so an unreadable profile is kept rather than deleted.
		param ([string] $ProfileFolder)
		$HivePath = Join-Path -Path $ProfileFolder -ChildPath 'NTUSER.DAT'
		If (-not (Test-Path -LiteralPath $HivePath)) { Return $false }
		$Stream = $null
		Try {
			$Stream = [System.IO.File]::Open($HivePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
			Return $false
		} Catch {
			Return $true
		} Finally {
			If ($Stream) { $Stream.Dispose() }
		}
	}

	Function Remove-ProfileScheduledTasks {
		# Windows suffixes the task name with the profile's SID for several per-user tasks it
		# creates automatically (OneDrive's Startup, Reporting, and Standalone Update tasks are
		# the common ones). Once the profile is gone these become orphaned entries that clutter
		# Task Scheduler and can error on their next scheduled run.
		param ([string] $ProfileSID)
		If (-not $ProfileSID) { Return }
		ForEach ($OrphanedTask in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like "*-$ProfileSID" })) {
			Try {
				Unregister-ScheduledTask -InputObject $OrphanedTask -ErrorAction Stop
				Write-Host "Removed orphaned scheduled task $($OrphanedTask.TaskName)." -ForegroundColor Green
			} Catch {
				Write-Host "Failed to remove scheduled task $($OrphanedTask.TaskName): $($_.Exception.Message)" -ForegroundColor Red
			}
		}
	}

	$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
	$Principal = New-Object Security.Principal.WindowsPrincipal($Identity)
	If (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
		Write-Host "Remove-StaleProfiles requires an elevated session. Run as Administrator." -ForegroundColor Red
		Return
	}

	# A malformed exclusion regex must fail closed, not fall through to deletions.
	Try {
		$null = [regex]::new($ExcludePattern)
	} Catch {
		Write-Host "ExcludePattern '$ExcludePattern' is not a valid regular expression: $($_.Exception.Message)" -ForegroundColor Red
		Return
	}

	If ($PSCmdlet.ParameterSetName -eq 'Months') {
		$CutoffDate = (Get-Date).AddMonths(-$Months)
		$ThresholdText = "$Months month(s)"
	} Else {
		$CutoffDate = (Get-Date).AddDays(-$Days)
		$ThresholdText = "$Days day(s)"
	}

	Write-Host "Checking for user profiles with no activity since $($CutoffDate.ToString('yyyy-MM-dd')) ($ThresholdText)..." -ForegroundColor Cyan

	Try {
		$AllProfiles = @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop)
		# A null CreationTime (seen on damaged profiles) passes the age gate; the activity
		# check below is still required before anything is removed.
		$Candidates = $AllProfiles | Where-Object {
			($_.Loaded -eq $false) -and
			($_.Special -ne $true) -and
			($_.LocalPath) -and
			($_.LocalPath -notmatch $ExcludePattern) -and
			((-not $_.CreationTime) -or ($_.CreationTime -lt $CutoffDate))
		}
	} Catch {
		Write-Host "Failed to enumerate user profiles: $($_.Exception.Message)" -ForegroundColor Red
		Return
	}

	If (-not $Candidates) {
		Write-Host "No unloaded user profiles older than $ThresholdText found." -ForegroundColor Green
		Return
	}

	# SIDs whose registry hive is mounted right now. This is the state
	# Win32_UserProfile.Loaded is meant to report, read straight from HKEY_USERS so a stale
	# or wrong WMI snapshot cannot green-light a profile whose owner is signed in.
	$InUseSIDs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
	ForEach ($HiveKey in @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
		$HiveSID = $HiveKey.PSChildName -replace '_Classes$', ''
		# Any SID shape counts. An Entra ID account on an Entra-joined machine is S-1-12-1,
		# not S-1-5-21, and matching only the latter would leave that user unprotected.
		If ($HiveSID -match '^S-1-') { [void]$InUseSIDs.Add($HiveSID) }
	}

	# SIDs holding a logon session. Catches a disconnected session that still owns running
	# processes, and any build where the hive enumeration above comes back short.
	ForEach ($LogonLink in @(Get-CimInstance -ClassName Win32_LoggedOnUser -ErrorAction SilentlyContinue)) {
		Try {
			$Account = New-Object System.Security.Principal.NTAccount($LogonLink.Antecedent.Domain, $LogonLink.Antecedent.Name)
			$ResolvedSID = $Account.Translate([System.Security.Principal.SecurityIdentifier]).Value
			If ($ResolvedSID -match '^S-1-') { [void]$InUseSIDs.Add($ResolvedSID) }
		} Catch { }
	}

	# Folder -> every SID that claims it. Two entries pointing at one folder is a real and
	# common repair artifact: an account deleted and recreated keeps the folder but gets a new
	# SID, and the usual hand fix for a temporary profile is to repoint ProfileImagePath at the
	# live folder. The abandoned entry then ages out on its own timestamps while the current
	# user is still working out of that folder, so no folder may be deleted on the strength of
	# a single entry's timestamps. The .bak suffix Windows adds to a failed profile load is
	# stripped first: that is the same account, not a second claimant.
	$SelfProfilePath = ''
	If ($env:USERPROFILE) { $SelfProfilePath = $env:USERPROFILE.TrimEnd('\') }

	$FolderClaims = @{}
	$ClaimList = @()
	$ClaimList += @($AllProfiles | ForEach-Object { [PSCustomObject]@{ Path = $_.LocalPath; SID = $_.SID } })
	$ClaimList += @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue | ForEach-Object {
		[PSCustomObject]@{
			Path = (Get-ItemProperty -Path $_.PSPath -Name 'ProfileImagePath' -ErrorAction SilentlyContinue).ProfileImagePath
			SID  = $_.PSChildName -replace '\.bak$', ''
		}
	})
	ForEach ($Claim in $ClaimList) {
		If (-not $Claim.Path -or -not $Claim.SID) { Continue }
		$ClaimKey = $Claim.Path.TrimEnd('\')
		If (-not $FolderClaims.ContainsKey($ClaimKey)) { $FolderClaims[$ClaimKey] = @() }
		If ($FolderClaims[$ClaimKey] -notcontains $Claim.SID) { $FolderClaims[$ClaimKey] += $Claim.SID }
	}

	$Results = [System.Collections.ArrayList]::new()

	ForEach ($StaleProfile in $Candidates) {
		$ProfilePath = $StaleProfile.LocalPath
		$ProfileSID = $StaleProfile.SID
		Write-Host "Assessing $ProfilePath" -ForegroundColor Cyan
		$Action = 'Kept'
		$LastActivity = $null
		$ActivitySource = $null

		If (-not (Test-Path -LiteralPath $ProfilePath)) {
			If ($PSCmdlet.ShouldProcess("$ProfilePath (SID: $ProfileSID)", "Remove orphaned profile registry entry")) {
				Try {
					Remove-CimInstance -InputObject $StaleProfile -ErrorAction Stop
					Write-Host "Removed orphaned profile entry for $ProfilePath (no folder on disk)." -ForegroundColor Green
					$Action = 'RemovedOrphan'
					Remove-ProfileScheduledTasks -ProfileSID $ProfileSID
				} Catch {
					Write-Host "Failed to remove orphaned profile entry for ${ProfilePath}: $($_.Exception.Message)" -ForegroundColor Red
					$Action = 'Failed'
				}
			} Else {
				$Action = 'Declined'
			}
		} Else {
			$ProfileRoot = Get-Item -LiteralPath $ProfilePath -Force -ErrorAction SilentlyContinue
			If (-not $ProfileRoot) {
				Write-Host "Unable to read $ProfilePath. Leaving the profile alone." -ForegroundColor Yellow
				$Action = 'Unreadable'
			} Else {
				# Prove the folder is idle before any timestamp is even consulted. Age is an
				# argument about the past; these three are about right now, and any one of them
				# firing means deleting would destroy data somebody is still using.
				$OtherClaimants = @()
				$ClaimKey = $ProfilePath.TrimEnd('\')
				If ($FolderClaims.ContainsKey($ClaimKey)) {
					$OtherClaimants = @($FolderClaims[$ClaimKey] | Where-Object { $_ -ne $ProfileSID })
				}
				$InUseReason = $null
				If ($OtherClaimants) {
					$InUseReason = "another profile entry ($($OtherClaimants -join ', ')) points at the same folder, so these timestamps do not describe whoever is using it"
				} ElseIf ($InUseSIDs.Contains($ProfileSID)) {
					$InUseReason = 'its registry hive is loaded or it holds a logon session, so the account is signed in'
				} ElseIf ($SelfProfilePath -and ($ClaimKey -eq $SelfProfilePath)) {
					$InUseReason = 'it is the profile of the account running this command'
				} ElseIf (Test-ProfileFolderInUse -ProfileFolder $ProfilePath) {
					$InUseReason = 'its NTUSER.DAT hive is locked, so the profile is loaded right now'
				}

				If ($InUseReason) {
					Write-Host "Keeping $ProfilePath ($InUseReason)." -ForegroundColor Yellow
					$Action = 'InUse'
					$ActivitySource = 'In use'
					[void]$Results.Add([PSCustomObject]@{
						ProfilePath    = $ProfilePath
						SID            = $ProfileSID
						LastActivity   = $LastActivity
						ActivitySource = $ActivitySource
						Action         = $Action
					})
					Continue
				}

				# Primary signal: the profile service's unload and cleanup-check timestamps, the
				# two values Windows itself ages profiles from since Windows 10 1809 and Server
				# 2019. They only move on a real unload or cleanup check, unlike file timestamps,
				# which Windows Update servicing and antivirus hive scans inflate.
				#
				# LocalProfileLoadTime is deliberately not one of them. A load time newer than
				# both of the others means the profile was loaded and never came back down, which
				# is either a session that is still open or a machine that lost power mid-session.
				# Microsoft's reference script (see .LINK) excludes it for that exact reason, with
				# the note that a winning load time "would most likely indicate profile currently
				# loaded or machine crashed". Ageing a profile from its load time reports a user
				# who has been signed in continuously since that date as idle since that date,
				# which is how a profile in daily use gets deleted as stale.
				$LoadTime = $null
				$RegInfo = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$ProfileSID" -ErrorAction SilentlyContinue
				If ($RegInfo) {
					$LoadTime = Convert-ProfileListTime -High $RegInfo.LocalProfileLoadTimeHigh -Low $RegInfo.LocalProfileLoadTimeLow
					$RegTimes = @()
					ForEach ($ValueName in 'LocalProfileUnLoadTime', 'LocalProfileCleanupCheckTime') {
						$Converted = Convert-ProfileListTime -High $RegInfo."$($ValueName)High" -Low $RegInfo."$($ValueName)Low"
						If ($Converted) { $RegTimes += $Converted }
					}
					# Only trust the unload/cleanup pair while the load that produced them has
					# already been accounted for. Once the load time is the newest of the three the
					# pair describes an earlier session, not the last one, and Windows falls back to
					# the NTUSER.DAT timestamp instead.
					If ($RegTimes) {
						$NewestRegTime = $RegTimes | Sort-Object -Descending | Select-Object -First 1
						If ((-not $LoadTime) -or ($LoadTime -le $NewestRegTime)) {
							$LastActivity = $NewestRegTime
							$ActivitySource = 'Profile service registry'
						}
					}
				}

				# A load with no matching unload is not activity, but a recent one is still proof
				# the profile was signed into inside the threshold, so it keeps the profile.
				If ((-not $LastActivity) -and $LoadTime -and ($LoadTime -ge $CutoffDate)) {
					Write-Host "Keeping $ProfilePath (signed in on $($LoadTime.ToString('yyyy-MM-dd')) and never unloaded, which is within $ThresholdText)." -ForegroundColor Yellow
					$Action = 'InUse'
					$ActivitySource = 'Profile service registry (load time)'
					[void]$Results.Add([PSCustomObject]@{
						ProfilePath    = $ProfilePath
						SID            = $ProfileSID
						LastActivity   = $LoadTime
						ActivitySource = $ActivitySource
						Action         = $Action
					})
					Continue
				}

				If (-not $LastActivity) {
					# Fallback for builds without usable profile service timestamps, and for the
					# abandoned-mid-session case above. Inflated by servicing, which errs toward
					# keeping profiles.
					$ActivityTimes = @($ProfileRoot.LastWriteTime)
					$Hive = Get-Item -LiteralPath (Join-Path -Path $ProfilePath -ChildPath 'NTUSER.DAT') -Force -ErrorAction SilentlyContinue
					If ($Hive) { $ActivityTimes += $Hive.LastWriteTime }
					$SubDirs = Get-ChildItem -LiteralPath $ProfilePath -Directory -Force -ErrorAction SilentlyContinue
					If ($SubDirs) { $ActivityTimes += @($SubDirs | ForEach-Object { $_.LastWriteTime }) }
					$LastActivity = $ActivityTimes | Sort-Object -Descending | Select-Object -First 1
					$ActivitySource = 'File timestamps'
				}

				$IdleDays = [int][math]::Floor(((Get-Date) - $LastActivity).TotalDays)
				Write-Host "Most recent activity on $ProfilePath was $IdleDays day(s) ago ($($LastActivity.ToString('yyyy-MM-dd'))). Source: $ActivitySource."

				If ($LastActivity -ge $CutoffDate) {
					Write-Host "Keeping $ProfilePath (activity within $ThresholdText)." -ForegroundColor Yellow
				} ElseIf ($PSCmdlet.ShouldProcess("$ProfilePath (SID: $ProfileSID, idle $IdleDays days)", "Permanently remove user profile and all of its files")) {
					Try {
						Remove-CimInstance -InputObject $StaleProfile -ErrorAction Stop
						Write-Host "Removed profile $ProfilePath (SID: $ProfileSID)." -ForegroundColor Green
						$Action = 'Removed'
						Remove-ProfileScheduledTasks -ProfileSID $ProfileSID
						If (Test-Path -LiteralPath $ProfilePath) {
							# Files surviving the profile service's own delete are usually transient
							# handles from the search indexer or antivirus. A locked hive is not that:
							# it means something is still working out of this folder, and
							# Remove-PathForcefully would delete what it can and queue the rest for
							# delete-on-reboot, destroying live data. Re-test before touching anything.
							If (Test-ProfileFolderInUse -ProfileFolder $ProfilePath) {
								Write-Host "Folder $ProfilePath is still in use after profile removal. Leaving the files in place; clear them once the machine has been rebooted and the folder is idle." -ForegroundColor Red
							} Else {
								Write-Host "Folder still present after profile removal. Force-removing leftovers..." -ForegroundColor Yellow
								Remove-PathForcefully -Path $ProfilePath
							}
						}
					} Catch {
						# Do not force-delete files when profile removal failed; a ProfileList entry
						# pointing at a gutted folder breaks that user's next logon.
						Write-Host "Failed to remove profile ${ProfilePath}: $($_.Exception.Message)" -ForegroundColor Red
						$Action = 'Failed'
					}
				} Else {
					$Action = 'Declined'
				}
			}
		}

		[void]$Results.Add([PSCustomObject]@{
			ProfilePath    = $ProfilePath
			SID            = $ProfileSID
			LastActivity   = $LastActivity
			ActivitySource = $ActivitySource
			Action         = $Action
		})
	}

	$RemovedCount = @($Results | Where-Object { $_.Action -in @('Removed', 'RemovedOrphan') }).Count
	$FailedCount = @($Results | Where-Object { $_.Action -eq 'Failed' }).Count
	$InUseCount = @($Results | Where-Object { $_.Action -eq 'InUse' }).Count
	Write-Host "Stale profile cleanup complete. Removed: $RemovedCount. Failed: $FailedCount. Held back as in use: $InUseCount. Assessed: $($Results.Count)." -ForegroundColor Cyan
	If ($PassThru) {
		Write-Output $Results
	}
}

Function Remove-SyncroAgent {
	<#
	.SYNOPSIS
		Removes the Syncro RMM agent from a Windows machine without an uninstall authorization code.

	.DESCRIPTION
		Built for MSP takeover scenarios where the previous provider's Syncro agent must be
		removed but the Syncro uninstall token is not available (e.g. the prior IT provider
		ghosted the client). Performs a manual teardown rather than calling the vendor
		uninstaller: disables and stops services, kills processes, deletes services with
		sc.exe, removes scheduled tasks, deletes program and data folders, and cleans the
		registry.

		The vendor uninstaller is deliberately NOT used. Syncro's uninstaller is what prompts
		for the authorization code, and run as SYSTEM with no interactive desktop it would hang
		waiting for input. sc.exe delete is used instead of Remove-Service because Remove-Service
		does not exist in Windows PowerShell 5.1, which is what most RMM deployment shells use.

		Designed to be pushed as SYSTEM from the new RMM. Idempotent and safe to re-run. Honors
		-WhatIf and -Confirm. Reuses the MauleTech PWSH library (Remove-PathForcefully,
		Get-InstalledApplication) when it can be loaded.

	.PARAMETER RemoveSplashtop
		Also removes the Splashtop Streamer that Syncro bundles for remote control. Off by
		default so an unrelated or legitimate Splashtop install is not touched. Enable only
		after confirming the Splashtop instance belongs to Syncro.

	.EXAMPLE
		Remove-SyncroAgent -Verbose
		Detects and removes Syncro, logging each step.

	.EXAMPLE
		Remove-SyncroAgent -WhatIf
		Shows what would be removed without changing anything.

	.EXAMPLE
		Remove-SyncroAgent -RemoveSplashtop -Verbose
		Removes Syncro and its bundled Splashtop Streamer.

	.NOTES
		Run elevated or as SYSTEM. A reboot may be required to finalize deletion of files that
		were locked at runtime (Remove-PathForcefully schedules those for delete-on-reboot).
	#>
	[CmdletBinding(SupportsShouldProcess = $True, ConfirmImpact = 'Medium')]
	param(
		[switch] $RemoveSplashtop
	)

	# --- Load MauleTech PWSH helpers if not already present in the session ---
	If (-not (Get-Command Remove-PathForcefully -ErrorAction SilentlyContinue)) {
		Write-Verbose 'Remove-PathForcefully not found. Attempting to load MauleTech PWSH library.'
		Try {
			# 3072|768|192 = TLS 1.2|1.1|1.0 as integers. Literal form so it still parses on old .NET where the named enum members are undefined.
			[System.Net.ServicePointManager]::SecurityProtocol = 3072 -bor 768 -bor 192
			Invoke-RestMethod 'https://raw.githubusercontent.com/MauleTech/PWSH/refs/heads/main/LoadFunctions.txt' | Invoke-Expression
		} Catch {
			Write-Verbose "Could not load PWSH library: $($_.Exception.Message). Falling back to built-in removal only."
		}
	}

	# --- Warn (do not block) if not elevated ---
	$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
	If (-not $IsAdmin) { Write-Warning 'Not running elevated. Service and registry removal will likely fail. Run as Administrator or SYSTEM.' }

	# --- Known Syncro component identifiers ---
	# Wildcard patterns catch every version-specific name in one shot:
	# Syncro, SyncroLive, SyncroOvermind (display "SyncroRecovery", the watchdog), and legacy Kabuto.*
	$ServicePatterns = @('Syncro*', 'Kabuto*')
	$ProcessPatterns = @('Syncro*', 'Kabuto*')
	$FolderPaths = @(
		"$env:ProgramFiles\RepairTech\Syncro",
		"${env:ProgramFiles(x86)}\RepairTech\Syncro",
		"$env:ProgramFiles\RepairTech\Kabuto",
		"$env:ProgramData\Syncro",
		"$env:ProgramData\RepairTech"
	)
	$RegPaths = @(
		'HKLM:\SOFTWARE\RepairTech',
		'HKLM:\SOFTWARE\WOW6432Node\RepairTech'
	)
	$TaskMatch    = 'Syncro|RepairTech|Kabuto'
	$DisplayMatch = 'Syncro|Kabuto'

	If ($RemoveSplashtop) {
		Write-Verbose 'RemoveSplashtop set. Splashtop Streamer will also be targeted.'
		$ServicePatterns += 'SplashtopRemoteService'
		$ProcessPatterns += @('SRService', 'SRManager', 'SRFeature')
		$FolderPaths  += @(
			"$env:ProgramFiles\Splashtop\Splashtop Remote\Server",
			"${env:ProgramFiles(x86)}\Splashtop\Splashtop Remote\Server"
		)
		$DisplayMatch  = 'Syncro|Kabuto|Splashtop'
	}

	# --- Detection: is anything Syncro present? ---
	$FoundServices = @(Get-Service -Name $ServicePatterns -ErrorAction SilentlyContinue)
	$FoundFolders  = $FolderPaths | Where-Object { Test-Path -LiteralPath $_ }
	$FoundReg      = $RegPaths    | Where-Object { Test-Path -LiteralPath $_ }
	$AppHit        = $False
	If (Get-Command Get-InstalledApplication -ErrorAction SilentlyContinue) {
		$AppHit = [bool](Get-InstalledApplication -Name $DisplayMatch)
	}

	If (-not ($FoundServices -or $FoundFolders -or $FoundReg -or $AppHit)) {
		Write-Host 'Syncro does not appear to be installed. Nothing to do.' -ForegroundColor Cyan
		return [PSCustomObject]@{ Computer = $env:COMPUTERNAME; SyncroFound = $False; Removed = $False; RebootRecommended = $False }
	}

	Write-Host 'Syncro components detected. Beginning removal.' -ForegroundColor Cyan
	$RebootRecommended = $False

	# --- 1. Disable startup on ALL matched services first, then stop them. ---
	# --- Disabling before stopping prevents SyncroOvermind (the watchdog) from relaunching siblings. ---
	ForEach ($svc in $FoundServices) {
		If ($PSCmdlet.ShouldProcess($svc.Name, 'Disable service startup')) {
			Write-Verbose "Disabling service: $($svc.Name)"
			Set-Service -Name $svc.Name -StartupType Disabled -ErrorAction SilentlyContinue
		}
	}
	ForEach ($svc in $FoundServices) {
		If ($PSCmdlet.ShouldProcess($svc.Name, 'Stop service')) {
			Write-Verbose "Stopping service: $($svc.Name)"
			Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
		}
	}

	# --- 2. Kill processes ---
	$ProcNames = @(Get-Process -Name $ProcessPatterns -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name -Unique)
	ForEach ($pn in $ProcNames) {
		If ($PSCmdlet.ShouldProcess($pn, 'Stop process')) {
			Write-Verbose "Stopping process: $pn"
			Stop-Process -Name $pn -Force -ErrorAction SilentlyContinue
		}
	}
	Start-Sleep -Seconds 3

	# --- 3. Delete services (sc.exe for 5.1 compatibility) ---
	ForEach ($svc in @(Get-Service -Name $ServicePatterns -ErrorAction SilentlyContinue)) {
		If ($PSCmdlet.ShouldProcess($svc.Name, 'Delete service')) {
			Write-Verbose "Deleting service: $($svc.Name)"
			$null = & "$env:SystemRoot\System32\sc.exe" delete "$($svc.Name)"
		}
	}

	# --- 4. Remove scheduled tasks ---
	$tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { ($_.TaskName + $_.TaskPath) -match $TaskMatch }
	ForEach ($task in $tasks) {
		If ($PSCmdlet.ShouldProcess("$($task.TaskPath)$($task.TaskName)", 'Unregister scheduled task')) {
			Write-Verbose "Removing scheduled task: $($task.TaskPath)$($task.TaskName)"
			Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$False -ErrorAction SilentlyContinue
		}
	}

	# --- 5. Delete folders ---
	ForEach ($path in $FolderPaths) {
		If (Test-Path -LiteralPath $path) {
			If ($PSCmdlet.ShouldProcess($path, 'Delete folder')) {
				Write-Verbose "Removing folder: $path"
				If (Get-Command Remove-PathForcefully -ErrorAction SilentlyContinue) {
					Remove-PathForcefully -Path $path
				} Else {
					Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
				}
				If (Test-Path -LiteralPath $path) { $RebootRecommended = $True }
			}
		}
	}

	# --- 6. Clean registry: RepairTech keys ---
	ForEach ($reg in $RegPaths) {
		If (Test-Path -LiteralPath $reg) {
			If ($PSCmdlet.ShouldProcess($reg, 'Remove registry key')) {
				Write-Verbose "Removing registry key: $reg"
				Remove-Item -LiteralPath $reg -Recurse -Force -ErrorAction SilentlyContinue
			}
		}
	}

	# --- 6b. Clean registry: Uninstall entries whose DisplayName matches ---
	$UninstallRoots = @(
		'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
		'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
	)
	ForEach ($root in $UninstallRoots) {
		If (Test-Path -LiteralPath $root) {
			Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue | ForEach-Object {
				$dn = (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).DisplayName
				If ($dn -and $dn -match $DisplayMatch) {
					If ($PSCmdlet.ShouldProcess("$dn ($($_.PSChildName))", 'Remove Uninstall registry entry')) {
						Write-Verbose "Removing Uninstall entry: $dn"
						Remove-Item -LiteralPath $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue
					}
				}
			}
		}
	}

	# --- 7. Verify ---
	$StillServices = @(Get-Service -Name $ServicePatterns -ErrorAction SilentlyContinue)
	$StillFolders  = $FolderPaths | Where-Object { Test-Path -LiteralPath $_ }
	$StillReg      = $RegPaths    | Where-Object { Test-Path -LiteralPath $_ }
	$Clean         = -not ($StillServices -or $StillReg)
	$FullyClean    = ($Clean -and -not $StillFolders)

	If ($FullyClean) {
		Write-Host 'Syncro removal complete. No remaining services, folders, or registry keys detected.' -ForegroundColor Green
	} ElseIf ($Clean -and $RebootRecommended) {
		Write-Host 'Syncro services and registry removed. Some files are locked and scheduled for delete-on-reboot. Reboot to finalize.' -ForegroundColor Yellow
	} Else {
		Write-Warning 'Some Syncro components could not be removed. Review remaining items below.'
		If ($StillServices) { Write-Warning ("Remaining services: " + ($StillServices.Name -join ', ')) }
		If ($StillFolders)  { Write-Warning ("Remaining folders: "  + ($StillFolders  -join ', ')) }
		If ($StillReg)      { Write-Warning ("Remaining reg keys: " + ($StillReg      -join ', ')) }
	}

	return [PSCustomObject]@{
		Computer          = $env:COMPUTERNAME
		SyncroFound       = $True
		Removed           = $FullyClean
		RebootRecommended = $RebootRecommended
	}
}

Function Remove-UserProfile {
<#
	.SYNOPSIS
		Removes a specific local user profile, stale or not, the way Windows removes it.

	.DESCRIPTION
		Targeted counterpart to Remove-StaleProfiles. Rather than aging every profile on the
		machine, this removes the profile you name, no matter how recently it was used. Useful
		for prepping a machine for a new user, or for rebuilding a corrupt profile (the
		"You've been signed in with a temporary profile" case).

		A profile can be named by user name, by SID, or by profile folder path. For each match
		the function:
		  - Deletes the profile with Remove-CimInstance against Win32_UserProfile, which
			removes the ProfileList registry entry and the profile folder together. Deleting
			the folder by hand leaves the registry entry orphaned, which is exactly what makes
			the next logon land in a temporary profile.
		  - Force-removes anything left on disk afterwards with Remove-PathForcefully.
		  - Removes leftover ProfileList entries for the same SID or folder, including the
			<SID>.bak entry left behind by a failed profile load.
		  - Removes orphaned ProfileGuid entries that referenced the deleted SID.
		  - Removes that user's per-user scheduled tasks. Windows suffixes the task name with
			the profile's SID for several tasks it creates automatically (OneDrive's Startup,
			Reporting, and Standalone Update tasks are the common ones); once the profile is
			gone these become orphaned entries that clutter Task Scheduler and can error on
			their next scheduled run.
		  - Handles the half-deleted states too: a ProfileList entry whose folder is already
			gone, and a profile folder that no ProfileList entry points at.

		Never touches the special service profiles (S-1-5-18, S-1-5-19, S-1-5-20), the
		All Users, Default, Default User, LocalService, NetworkService and Public folders, or
		the profile of the account running the command.

		Profiles that are currently loaded (the user is still signed in) are skipped unless
		-Force is supplied. Sign the user out first where possible; removing a loaded profile
		usually leaves locked files that only clear on reboot.

		Deleting a profile permanently destroys any data stored only in that profile. Use
		-BackupPath first when the data matters. Supports -WhatIf and prompts per profile;
		pass -Confirm:$false for unattended RMM use. Requires an elevated session.

	.PARAMETER UserName
		One or more user names to remove. Matched against the profile folder name (including
		domain-suffixed folders such as jdoe.CONTOSO) and against the account name the SID
		resolves to, in either 'jdoe' or 'CONTOSO\jdoe' form. If no profile matches but a
		leftover folder of that name exists under the profiles directory, the folder is
		treated as an orphan and removed.

	.PARAMETER SID
		One or more security identifiers to remove, e.g. 'S-1-5-21-1234567890-...'. Use this
		when the account is already deleted from AD and the profile shows as "Unknown Account".

	.PARAMETER ProfilePath
		One or more full profile folder paths to remove, e.g. 'C:\Users\jdoe'. Matched against
		Win32_UserProfile.LocalPath and against ProfileList\ProfileImagePath.

	.PARAMETER BackupPath
		Copies the profile folder into this directory before deleting it. Each profile lands in
		its own timestamped subfolder. The copy uses robocopy with /XJ so the AppData junctions
		inside a profile do not send it into a loop. If the backup fails, the profile is left
		alone. The backup destination cannot live inside the profile being removed.

	.PARAMETER Force
		Removes the profile even if it is currently loaded (the user is signed in). Expect
		locked files and a reboot to finish the cleanup. Without this switch loaded profiles
		are reported and skipped.

	.PARAMETER PassThru
		Outputs a result object for each target (Target, ProfilePath, SID, Loaded, BackupPath,
		Action).

	.EXAMPLE
		Remove-UserProfile -UserName jdoe -WhatIf
		Shows exactly what would be removed for jdoe without changing anything.

	.EXAMPLE
		Remove-UserProfile -UserName jdoe
		Removes jdoe's profile and registry entries after a confirmation prompt. Run this with
		jdoe signed out, then have them sign back in to get a freshly built profile.

	.EXAMPLE
		Remove-UserProfile -UserName jdoe -BackupPath 'D:\ProfileBackups'
		Copies C:\Users\jdoe to D:\ProfileBackups\jdoe-20250114-101500 first, then removes the
		profile. Nothing is deleted if the copy fails.

	.EXAMPLE
		Remove-UserProfile -UserName 'olduser1','olduser2','contractor' -Confirm:$false
		Clears several profiles unattended, e.g. when prepping a machine for a new user.

	.EXAMPLE
		Remove-UserProfile -SID 'S-1-5-21-1004336348-1177238915-682003330-1013' -Confirm:$false
		Removes a profile whose account no longer exists and shows as "Unknown Account".

	.EXAMPLE
		Remove-UserProfile -ProfilePath 'C:\Users\jdoe.CONTOSO' -Force -PassThru
		Removes a domain-suffixed profile even though it is loaded, and returns a result object
		for logging.

	.LINK
		https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/delete-user-profile

	.LINK
		https://learn.microsoft.com/en-us/troubleshoot/windows-server/support-tools/scripts-to-cleanup-profile-folder-information-and-prevent-temp-user-profiles-from-being-created
#>
	[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'UserName')]
	param (
		[Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'UserName')]
		[ValidateNotNullOrEmpty()]
		[string[]] $UserName,

		[Parameter(Mandatory = $true, ParameterSetName = 'SID')]
		[ValidatePattern('^S-1-[0-9\-]+$')]
		[string[]] $SID,

		[Parameter(Mandatory = $true, ParameterSetName = 'ProfilePath')]
		[ValidateNotNullOrEmpty()]
		[string[]] $ProfilePath,

		[ValidateNotNullOrEmpty()]
		[string] $BackupPath,

		[switch] $Force,

		[switch] $PassThru
	)

	$ProfileListKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
	$ProfileGuidKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileGuid'
	# Service SIDs and shared/template folders that must never be deleted, per the Microsoft
	# orphaned-profile cleanup guidance linked above.
	$ProtectedSIDs = @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')
	$ProtectedNames = @('All Users', 'Default', 'Default User', 'LocalService', 'NetworkService', 'Public')

	Function Get-ProfileRegistryEntry {
		# Every ProfileList child key, including the <SID>.bak entries that Win32_UserProfile
		# does not surface.
		param ([string] $KeyPath)
		Get-ChildItem -Path $KeyPath -ErrorAction SilentlyContinue | ForEach-Object {
			$ImagePath = (Get-ItemProperty -LiteralPath $_.PSPath -Name 'ProfileImagePath' -ErrorAction SilentlyContinue).ProfileImagePath
			[PSCustomObject]@{
				KeyName  = $_.PSChildName
				SID      = ($_.PSChildName -replace '\.bak$', '')
				Path     = $(If ($ImagePath) { $ImagePath.TrimEnd('\') } Else { $null })
				PSPath   = $_.PSPath
				IsBackup = ($_.PSChildName -like '*.bak')
			}
		}
	}

	Function Resolve-ProfileAccountName {
		param ([string] $ProfileSID)
		If (-not $ProfileSID) { Return $null }
		Try {
			Return (New-Object System.Security.Principal.SecurityIdentifier($ProfileSID)).Translate([System.Security.Principal.NTAccount]).Value
		} Catch {
			Return $null
		}
	}

	Function Test-ProfileNameMatch {
		param ([string] $Name, [string] $Account, [string] $Path)
		If ($Path) {
			$Leaf = Split-Path -Path $Path -Leaf
			# Domain logons produce jdoe.CONTOSO / jdoe.000 style folders for the same user.
			If (($Leaf -ieq $Name) -or ($Leaf -ilike ([System.Management.Automation.WildcardPattern]::Escape($Name) + '.*'))) { Return $true }
		}
		If ($Account) {
			If ($Account -ieq $Name) { Return $true }
			If (($Account -split '\\')[-1] -ieq $Name) { Return $true }
		}
		Return $false
	}

	Function Backup-ProfileFolder {
		# Robocopy rather than Copy-Item: profile folders contain junctions such as
		# AppData\Local\Application Data that point back at themselves, and Copy-Item -Recurse
		# follows them until it dies. /XJ skips them.
		param ([string] $Source, [string] $Destination)
		$Robocopy = Join-Path -Path $env:SystemRoot -ChildPath 'System32\robocopy.exe'
		Try {
			$null = & $Robocopy $Source $Destination /E /XJ /R:1 /W:1 /COPY:DAT /DCOPY:DAT /NFL /NDL /NP /NJH /NJS
			Return $LASTEXITCODE
		} Catch {
			Write-Host "Robocopy could not be run: $($_.Exception.Message)" -ForegroundColor Red
			Return 16
		}
	}

	Function Remove-ProfileScheduledTasks {
		# Windows suffixes the task name with the profile's SID for several per-user tasks it
		# creates automatically (OneDrive's Startup, Reporting, and Standalone Update tasks are
		# the common ones). Once the profile is gone these become orphaned entries that clutter
		# Task Scheduler and can error on their next scheduled run.
		param ([string] $ProfileSID)
		If (-not $ProfileSID) { Return }
		ForEach ($OrphanedTask in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like "*-$ProfileSID" })) {
			Try {
				Unregister-ScheduledTask -InputObject $OrphanedTask -ErrorAction Stop
				Write-Host "Removed orphaned scheduled task $($OrphanedTask.TaskName)." -ForegroundColor Green
			} Catch {
				Write-Host "Failed to remove scheduled task $($OrphanedTask.TaskName): $($_.Exception.Message)" -ForegroundColor Red
			}
		}
	}

	$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
	$Principal = New-Object Security.Principal.WindowsPrincipal($Identity)
	If (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
		Write-Host "Remove-UserProfile requires an elevated session. Run as Administrator." -ForegroundColor Red
		Return
	}
	$CurrentSID = $Identity.User.Value

	$ProfilesDirectory = (Get-ItemProperty -Path $ProfileListKey -Name 'ProfilesDirectory' -ErrorAction SilentlyContinue).ProfilesDirectory
	If (-not $ProfilesDirectory) { $ProfilesDirectory = Join-Path -Path $env:SystemDrive -ChildPath 'Users' }
	$ProfilesDirectory = $ProfilesDirectory.TrimEnd('\')

	If ($BackupPath) {
		$BackupPath = $BackupPath.TrimEnd('\')
		If (-not (Test-Path -LiteralPath $BackupPath)) {
			Try {
				$null = New-Item -Path $BackupPath -ItemType Directory -Force -ErrorAction Stop
			} Catch {
				Write-Host "Unable to create backup folder ${BackupPath}: $($_.Exception.Message)" -ForegroundColor Red
				Return
			}
		}
	}

	Try {
		$AllProfiles = @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop)
	} Catch {
		Write-Host "Failed to enumerate user profiles: $($_.Exception.Message)" -ForegroundColor Red
		Return
	}
	$RegEntries = @(Get-ProfileRegistryEntry -KeyPath $ProfileListKey)

	$AccountNameBySID = @{}
	ForEach ($UserProfile in $AllProfiles) {
		If ($UserProfile.SID -and -not $AccountNameBySID.ContainsKey($UserProfile.SID)) {
			$AccountNameBySID[$UserProfile.SID] = Resolve-ProfileAccountName -ProfileSID $UserProfile.SID
		}
	}

	Switch ($PSCmdlet.ParameterSetName) {
		'SID'         { $Targets = $SID }
		'ProfilePath' { $Targets = $ProfilePath }
		Default       { $Targets = $UserName }
	}

	$Results = [System.Collections.ArrayList]::new()

	ForEach ($RawTarget in $Targets) {
		$Target = "$RawTarget".Trim()
		If (-not $Target) { Continue }

		# --- Resolve the target to zero or more profiles ---
		$WorkItems = [System.Collections.ArrayList]::new()
		$CandidatePath = $null
		$MatchedProfiles = @()

		Switch ($PSCmdlet.ParameterSetName) {
			'SID' {
				$MatchedProfiles = @($AllProfiles | Where-Object { $_.SID -ieq $Target })
				$CandidatePath = $RegEntries | Where-Object { ($_.SID -ieq $Target) -and $_.Path } | Select-Object -First 1 -ExpandProperty Path
			}
			'ProfilePath' {
				$CandidatePath = $Target.TrimEnd('\')
				$MatchedProfiles = @($AllProfiles | Where-Object { $_.LocalPath -and ($_.LocalPath.TrimEnd('\') -ieq $CandidatePath) })
			}
			Default {
				$MatchedProfiles = @($AllProfiles | Where-Object {
					Test-ProfileNameMatch -Name $Target -Account $AccountNameBySID[$_.SID] -Path $_.LocalPath
				})
				# A plain user name maps to <ProfilesDirectory>\<name> when nothing else matches.
				If ($Target.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -lt 0) {
					$CandidatePath = Join-Path -Path $ProfilesDirectory -ChildPath $Target
				}
			}
		}

		ForEach ($Match in $MatchedProfiles) {
			[void]$WorkItems.Add([PSCustomObject]@{
				CimProfile = $Match
				Path       = $(If ($Match.LocalPath) { $Match.LocalPath.TrimEnd('\') } Else { $null })
				SID        = $Match.SID
				Loaded     = [bool]$Match.Loaded
				Special    = [bool]$Match.Special
			})
		}

		If (($WorkItems.Count -eq 0) -and $CandidatePath) {
			# Nothing in Win32_UserProfile. Look for the half-deleted leftovers: a ProfileList
			# entry (or .bak entry) pointing at the folder, or a folder with no entry at all.
			$LeftoverEntries = @($RegEntries | Where-Object { $_.Path -and ($_.Path -ieq $CandidatePath) })
			If ($PSCmdlet.ParameterSetName -eq 'SID') {
				$LeftoverEntries += @($RegEntries | Where-Object { $_.SID -ieq $Target })
			}
			$LeftoverEntries = @($LeftoverEntries | Sort-Object -Property PSPath -Unique)

			If ($LeftoverEntries -or (Test-Path -LiteralPath $CandidatePath)) {
				[void]$WorkItems.Add([PSCustomObject]@{
					CimProfile = $null
					Path       = $CandidatePath
					SID        = $(If ($LeftoverEntries) { $LeftoverEntries[0].SID } Else { $null })
					Loaded     = $false
					Special    = $false
				})
			}
		}

		If ($WorkItems.Count -eq 0) {
			Write-Host "No profile found for '$Target'." -ForegroundColor Yellow
			[void]$Results.Add([PSCustomObject]@{
				Target = $Target; ProfilePath = $null; SID = $null; Loaded = $false; BackupPath = $null; Action = 'NotFound'
			})
			Continue
		}

		If ($WorkItems.Count -gt 1) {
			Write-Host "'$Target' matched $($WorkItems.Count) profiles: $(($WorkItems | ForEach-Object { $_.Path }) -join ', ')" -ForegroundColor Yellow
		}

		# --- Process each resolved profile ---
		ForEach ($Item in $WorkItems) {
			$ItemPath = $Item.Path
			$ItemSID = $Item.SID
			$Action = 'Skipped'
			$BackupDestination = $null
			$Leaf = $null
			$Display = "SID $ItemSID"
			If ($ItemPath) {
				$Leaf = Split-Path -Path $ItemPath -Leaf
				$Display = $ItemPath
			}

			Write-Host "Assessing $Display" -ForegroundColor Cyan

			# --- Guards. Anything shared, system owned, or in use by this session is off limits. ---
			$ProtectReason = $null
			If ($Item.Special) { $ProtectReason = 'it is a special system profile' }
			ElseIf ($ItemSID -and ($ProtectedSIDs -contains $ItemSID)) { $ProtectReason = 'it belongs to a well-known service account' }
			ElseIf ($ItemSID -and ($ItemSID -ieq $CurrentSID)) { $ProtectReason = 'it belongs to the account running this command' }
			ElseIf ($Leaf -and ($ProtectedNames -icontains $Leaf)) { $ProtectReason = 'it is a shared or template profile folder' }
			ElseIf ($ItemPath -and ($ItemPath -ieq $ProfilesDirectory)) { $ProtectReason = 'it is the profiles directory itself' }
			ElseIf ($ItemPath -and ($ItemPath -imatch '^[A-Za-z]:\\?$')) { $ProtectReason = 'it is a drive root' }
			ElseIf ($ItemPath -and ($ItemPath -ieq $env:SystemRoot.TrimEnd('\'))) { $ProtectReason = 'it is the Windows directory' }
			ElseIf ($ItemPath -and $ItemPath.StartsWith((Join-Path -Path $env:SystemRoot -ChildPath 'ServiceProfiles\'), [System.StringComparison]::OrdinalIgnoreCase)) { $ProtectReason = 'it is a service account profile' }

			If ($ProtectReason) {
				Write-Host "Refusing to remove $Display because $ProtectReason." -ForegroundColor Red
				[void]$Results.Add([PSCustomObject]@{
					Target = $Target; ProfilePath = $ItemPath; SID = $ItemSID; Loaded = $Item.Loaded; BackupPath = $null; Action = 'Protected'
				})
				Continue
			}

			If ($Item.Loaded -and -not $Force) {
				Write-Host "$Display is currently loaded (the user is still signed in). Sign the session out and re-run, or use -Force." -ForegroundColor Yellow
				[void]$Results.Add([PSCustomObject]@{
					Target = $Target; ProfilePath = $ItemPath; SID = $ItemSID; Loaded = $true; BackupPath = $null; Action = 'Loaded'
				})
				Continue
			}
			If ($Item.Loaded) {
				Write-Warning "$Display is loaded. Removing it anyway because -Force was supplied. Expect locked files and a reboot to finish the cleanup."
			}

			If (-not $PSCmdlet.ShouldProcess("$Display (SID: $ItemSID)", "Permanently remove user profile and all of its files")) {
				[void]$Results.Add([PSCustomObject]@{
					Target = $Target; ProfilePath = $ItemPath; SID = $ItemSID; Loaded = $Item.Loaded; BackupPath = $null; Action = 'Declined'
				})
				Continue
			}

			# --- Optional backup, taken before anything is destroyed ---
			If ($BackupPath -and $ItemPath -and (Test-Path -LiteralPath $ItemPath)) {
				If (($BackupPath -ieq $ItemPath) -or $BackupPath.StartsWith(($ItemPath + '\'), [System.StringComparison]::OrdinalIgnoreCase)) {
					Write-Host "Backup path $BackupPath is inside the profile being removed. Skipping $Display." -ForegroundColor Red
					[void]$Results.Add([PSCustomObject]@{
						Target = $Target; ProfilePath = $ItemPath; SID = $ItemSID; Loaded = $Item.Loaded; BackupPath = $null; Action = 'BackupFailed'
					})
					Continue
				}
				$BackupDestination = Join-Path -Path $BackupPath -ChildPath "$Leaf-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
				Write-Host "Backing up $ItemPath to $BackupDestination..." -ForegroundColor Cyan
				$RoboExit = Backup-ProfileFolder -Source $ItemPath -Destination $BackupDestination
				# Robocopy returns a bit map; anything under 8 means the copy succeeded.
				If ($RoboExit -ge 8) {
					Write-Host "Backup of $ItemPath failed (robocopy exit code $RoboExit). Leaving the profile alone." -ForegroundColor Red
					[void]$Results.Add([PSCustomObject]@{
						Target = $Target; ProfilePath = $ItemPath; SID = $ItemSID; Loaded = $Item.Loaded; BackupPath = $BackupDestination; Action = 'BackupFailed'
					})
					Continue
				}
				Write-Host "Backup complete." -ForegroundColor Green
			}

			# --- Removal ---
			If ($Item.CimProfile) {
				Try {
					Remove-CimInstance -InputObject $Item.CimProfile -ErrorAction Stop
					$Action = 'Removed'
					Write-Host "Removed profile $Display (SID: $ItemSID)." -ForegroundColor Green
				} Catch {
					# Do not force-delete the folder when the profile removal itself failed; a
					# ProfileList entry pointing at a gutted folder breaks that user's next logon.
					Write-Host "Failed to remove profile ${Display}: $($_.Exception.Message)" -ForegroundColor Red
					[void]$Results.Add([PSCustomObject]@{
						Target = $Target; ProfilePath = $ItemPath; SID = $ItemSID; Loaded = $Item.Loaded; BackupPath = $BackupDestination; Action = 'Failed'
					})
					Continue
				}
			} Else {
				Write-Host "No Win32_UserProfile entry for $Display. Cleaning up the leftovers directly." -ForegroundColor Yellow
				$Action = 'RemovedOrphan'
			}

			# Leftover ProfileList entries: duplicates pointing at the same folder, and the
			# <SID>.bak entry that a failed profile load leaves behind.
			ForEach ($Entry in @(Get-ProfileRegistryEntry -KeyPath $ProfileListKey)) {
				$SameSID = ($ItemSID -and ($Entry.SID -ieq $ItemSID))
				$SamePath = ($ItemPath -and $Entry.Path -and ($Entry.Path -ieq $ItemPath))
				If (-not ($SameSID -or $SamePath)) { Continue }
				Try {
					Remove-Item -LiteralPath $Entry.PSPath -Recurse -Force -ErrorAction Stop
					Write-Host "Removed leftover ProfileList entry $($Entry.KeyName)." -ForegroundColor Green
				} Catch {
					Write-Host "Failed to remove ProfileList entry $($Entry.KeyName): $($_.Exception.Message)" -ForegroundColor Red
				}
			}

			# Orphaned ProfileGuid entries pointing at a SID with no ProfileList key left.
			If ($ItemSID -and (Test-Path -LiteralPath $ProfileGuidKey)) {
				ForEach ($GuidKey in @(Get-ChildItem -Path $ProfileGuidKey -ErrorAction SilentlyContinue)) {
					$SidString = (Get-ItemProperty -LiteralPath $GuidKey.PSPath -Name 'SidString' -ErrorAction SilentlyContinue).SidString
					If ($SidString -and ($SidString -ieq $ItemSID) -and -not (Test-Path -LiteralPath (Join-Path -Path $ProfileListKey -ChildPath $SidString))) {
						Try {
							Remove-Item -LiteralPath $GuidKey.PSPath -Recurse -Force -ErrorAction Stop
							Write-Host "Removed orphaned ProfileGuid entry $($GuidKey.PSChildName)." -ForegroundColor Green
						} Catch {
							Write-Host "Failed to remove ProfileGuid entry $($GuidKey.PSChildName): $($_.Exception.Message)" -ForegroundColor Red
						}
					}
				}
			}

			Remove-ProfileScheduledTasks -ProfileSID $ItemSID

			# Whatever is still on disk.
			If ($ItemPath -and (Test-Path -LiteralPath $ItemPath)) {
				Write-Host "Folder still present. Force-removing $ItemPath..." -ForegroundColor Yellow
				Remove-PathForcefully -Path $ItemPath
				If (Test-Path -LiteralPath $ItemPath) {
					Write-Warning "$ItemPath still exists. Files were locked; reboot to finish the cleanup."
					$Action = 'RemovedPendingReboot'
				}
			}

			[void]$Results.Add([PSCustomObject]@{
				Target      = $Target
				ProfilePath = $ItemPath
				SID         = $ItemSID
				Loaded      = $Item.Loaded
				BackupPath  = $BackupDestination
				Action      = $Action
			})
		}
	}

	$RemovedCount = @($Results | Where-Object { $_.Action -in @('Removed', 'RemovedOrphan', 'RemovedPendingReboot') }).Count
	$FailedCount = @($Results | Where-Object { $_.Action -in @('Failed', 'BackupFailed') }).Count
	Write-Host "Profile removal complete. Removed: $RemovedCount. Failed: $FailedCount. Targets processed: $($Results.Count)." -ForegroundColor Cyan
	If ($PassThru) {
		Write-Output $Results
	}
}

# SIG # Begin signature block
# MIIoCgYJKoZIhvcNAQcCoIIn+zCCJ/cCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAZXXZlzs/1aSoB
# fHWmrDb3FFgHUvrfHF2kLJMSq6pJlaCCIRYwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# IFuOWrnX/0L0ZEry7w8I+13LarkelMWNnn+88ynCEhRjMA0GCSqGSIb3DQEBAQUA
# BIICAA/esn6rc2NME2dWYzG1ziAYonlsO95J2KovIsUauzeF/CJrWLReNHGs8gOZ
# N12Ei4co7D4iD2YpUQqdhpVwNQEkMS/y895XDfhExHtpBc3WUmNyzCWZ5k155f34
# 4vPZ4NqrsLhEWYtnucVtcB3CWzsbI4vMGjKitnr8mrB/HIF3Qofg75oea5Ckzzib
# v8wbeqq7JUuepfygIUFd+lhhzb9GxAC7UaR4LCtbKYQOniBhQV6aCXEoCe6BPenW
# xytf9znzz3F1Vu/A1Qk3i1OmATUfVFRR1JxwG4jf8O0YWIhGn/AQpxwRRs7ZicST
# FOuBcCvu90r6EPsF5y4q3mKEhXKLcrAqSYy+FEu0tlLP1ZRyfkrLWnHEME60qcoG
# PIfOHObl+exNUtpUyhnnaC/dGPiXCMUUKfqLdBAdrLIH2TPleVst9t0nqMz5LpR2
# NHzvbEG4gCOq5I9S6WYTjEozWzSQZl5U+vVFYPN93qLRBaS7Yy4xIKLXwrwaxWdS
# qCR+pkRP67IRQCThUv6ESAhkXfKpze8Ap9yZycNChHtqYsxQoShKCsU0TAQ+bF9D
# MZcvWCaCFA+LuxgU2E9FBtHYYJd4nreI7CMYkvj4Iq+sJYXVht5pvb/cfqOwhIm+
# rhJ1D66i8OpeUPaaTrDE52ModR6dWgL5nqoY85YefDp2U5/+oYIDJjCCAyIGCSqG
# SIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRp
# Z2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVT
# dGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIY
# NTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJ
# KoZIhvcNAQkFMQ8XDTI2MTIxNzE5NDgzMFowLwYJKoZIhvcNAQkEMSIEII4CyXDx
# 1cBzTIMilhWSNe7f9vjWZE9tXFbYvK999vm4MA0GCSqGSIb3DQEBAQUABIICAFKN
# wDYaomVVf28/kI3DcXhGYSy+W6Nnp/QYNeXszD8t9lgCf3xSdpk7IJcrOWk2KKHv
# QlAuaasf/4CxMc8J/l8N8tFTb81T7rFAUyqXGbbm4BG4hl+TvyVvaCF/1u9iPE+I
# wa9NhOd1SCkj72EgX3MKWuGVlT5qbFAQkFuLt+FrECRGrqJQIXCckyNwpGTuioXL
# LxvQV7wuzck5zRRZAGAimoPMy5uenO6QKNMZ9ujbDUlglNIyakqKDUEhsatqYPlg
# Yq3yA8Rf/V0rLdAN8VnA91WA96xJaBQbeBAy1JhafxFB0uVKgZf8c/q+j4NrAgc4
# foo3AOaJ1DOC9nPsAdmdR3tG2dNl92Mm5BseycVipXsOM8M1PQE21EbjBjN4dTPB
# E1s40IV15nk/hjBeBf3FPGoreVNt5V2rkiz+ocCrDftNQiBBM3oG8qjYyDgRCZrx
# PHMqJ2bkSKRXZ2JL0DdcLf10tMsmUhmgOfAFYYNCZFUdLGdakg+SAuUOKRgKi+zZ
# 8c19lN3nHb1gWV/XDMq/+VvrZAQ5uu1oIRVoNW6Lu8fAG4WqthdzB9gxcnuNoQ83
# 8RYP3CLMzGPQUzJEoVbQO7ZVg1P27gd4I8moz/2iUmV3Khau5ZWdVyN8sjnaoq75
# Kc95FK7IiZJH0XW+ZTh/Hi1DNAKVVDTls472/YI9
# SIG # End signature block
