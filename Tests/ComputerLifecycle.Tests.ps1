<#
.SYNOPSIS
	Pester tests for the computer lifecycle functions in Functions\PS-Get.psm1.
.DESCRIPTION
	Run with: Invoke-Pester .\Tests\ComputerLifecycle.Tests.ps1

	Written to run on the Pester 3.4 that ships with Windows as well as on
	Pester 5, on Windows PowerShell 5.1 and PowerShell 7. The Should syntax
	differs between those Pester versions, so assertions throw instead, and all
	test data is passed in through -TestCases.
#>

Import-Module (Join-Path $PSScriptRoot '..\Functions\PS-Get.psm1') -Force -DisableNameChecking

$script:CheckNames = @('Age', 'Windows11', 'Memory', 'BootDrive', 'OSDrive', 'Health', 'RepeatTickets', 'Warranty')

function New-TestCheckSet {
	# All eight checks passing, except the ones named in -Status.
	param([hashtable]$Status = @{}, [string[]]$Omit = @())
	foreach ($name in $script:CheckNames) {
		if ($Omit -contains $name) { continue }
		$state = 'Pass'
		if ($Status.ContainsKey($name)) { $state = $Status[$name] }
		[pscustomobject]@{ Name = $name; Status = $state; Value = $null; Detail = "$name is $state" }
	}
}

function New-TestFacts {
	# Facts for a healthy two year old computer, except the ones named in -Override.
	param([hashtable]$Override = @{})
	$inv = [System.Globalization.CultureInfo]::InvariantCulture
	$facts = [ordered]@{
		ComputerName             = 'TESTPC'
		CollectedAt              = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss', $inv)
		Manufacturer             = 'Contoso'
		Model                    = 'TestBook 14'
		SerialNumber             = 'ABC1234'
		BaseBoardManufacturer    = 'Contoso'
		BaseBoardProduct         = '0X8DXD'
		BiosReleaseDate         = (Get-Date).AddYears(-2).ToString('yyyy-MM-dd', $inv)
		OSInstallDate            = (Get-Date).AddYears(-1).ToString('yyyy-MM-dd', $inv)
		EarliestOSInstallDate    = (Get-Date).AddYears(-2).ToString('yyyy-MM-dd', $inv)
		PurchaseDate             = (Get-Date).AddYears(-2).ToString('yyyy-MM-dd', $inv)
		ShipDate                 = $null
		WarrantyEndDate          = (Get-Date).AddYears(1).ToString('yyyy-MM-dd', $inv)
		RepeatTicketCount        = 0
		CpuName                  = 'Intel(R) Core(TM) i5-1235U'
		TpmPresent               = $true
		TpmSpecVersion           = '2.0, 0, 1.59'
		FirmwareType             = 'UEFI'
		SecureBootEnabled        = $true
		MemoryInstalledGB        = 16
		MemoryVisibleGB          = 15.7
		OSDrive                  = 'C:'
		OSDriveSizeGB            = 237.5
		OSDriveFreeGB            = 120.2
		BootDiskModel            = 'Contoso NVMe 256GB'
		BootDiskMediaType        = 'SSD'
		BootDiskBusType          = 'NVMe'
		PhysicalDiskName         = @('Contoso NVMe 256GB')
		PhysicalDiskBusType      = @('NVMe')
		PhysicalDiskHealthStatus = @('Healthy')
		SmartPredictFailure      = $false
		CollectionErrors         = @()
	}
	foreach ($key in $Override.Keys) { $facts[$key] = $Override[$key] }
	[pscustomobject]$facts
}

$script:AsOf = New-Object System.DateTime 2026, 1, 1
$script:Years = { param([double]$Count) (Get-Date).AddDays(-365.25 * $Count).ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture) }

Describe 'Get-ComputerLifecycleOutcome' {
	$allFail = @{}
	foreach ($name in $script:CheckNames) { $allFail[$name] = 'Fail' }
	$cases = @(
		@{ Case = 'every check passes'; Checks = @(New-TestCheckSet); Expected = 'Keep' },
		@{ Case = 'one hard check fails'; Checks = @(New-TestCheckSet -Status @{ Memory = 'Fail' }); Expected = 'Replace now' },
		@{ Case = 'a fail sits beside warn and unknown results'; Checks = @(New-TestCheckSet -Status @{ BootDrive = 'Fail'; Age = 'Warn'; Health = 'Unknown' }); Expected = 'Replace now' },
		@{ Case = 'every check fails'; Checks = @(New-TestCheckSet -Status $allFail); Expected = 'Replace now' },
		@{ Case = 'a hard check is unknown and nothing fails'; Checks = @(New-TestCheckSet -Status @{ Windows11 = 'Unknown' }); Expected = 'Needs review' },
		@{ Case = 'a hard check is unknown and another warns'; Checks = @(New-TestCheckSet -Status @{ Health = 'Unknown'; Age = 'Warn' }); Expected = 'Needs review' },
		@{ Case = 'age warns'; Checks = @(New-TestCheckSet -Status @{ Age = 'Warn' }); Expected = 'Plan to replace' },
		@{ Case = 'warranty warns'; Checks = @(New-TestCheckSet -Status @{ Warranty = 'Warn' }); Expected = 'Plan to replace' },
		@{ Case = 'age warns and the soft warranty check is unknown'; Checks = @(New-TestCheckSet -Status @{ Age = 'Warn'; Warranty = 'Unknown' }); Expected = 'Plan to replace' },
		@{ Case = 'only the soft warranty check is unknown'; Checks = @(New-TestCheckSet -Status @{ Warranty = 'Unknown' }); Expected = 'Needs review' },
		@{ Case = 'a required check is missing'; Checks = @(New-TestCheckSet -Omit 'OSDrive'); Expected = 'Needs review' },
		@{ Case = 'a status is not recognized'; Checks = @(New-TestCheckSet -Status @{ Memory = 'Maybe' }); Expected = 'Needs review' },
		@{ Case = 'a status is blank'; Checks = @(New-TestCheckSet -Status @{ Memory = '' }); Expected = 'Needs review' },
		@{ Case = 'a fail status is lower case'; Checks = @(New-TestCheckSet -Status @{ Memory = 'fail' }); Expected = 'Replace now' }
	)

	It 'returns "<Expected>" when <Case>' -TestCases $cases {
		param($Case, $Checks, $Expected)
		$outcome = Get-ComputerLifecycleOutcome -CheckResult $Checks
		if ($outcome.SuggestedOutcome -ne $Expected) { throw "Expected '$Expected' but got '$($outcome.SuggestedOutcome)'." }
		if (@($outcome.Reasons).Count -lt 1) { throw 'Expected at least one reason.' }
	}

	It 'returns "Needs review" when <Case>' -TestCases @(
		@{ Case = 'no results are supplied'; Checks = @() },
		@{ Case = 'the results are null'; Checks = $null }
	) {
		param($Case, $Checks)
		$outcome = Get-ComputerLifecycleOutcome -CheckResult $Checks
		if ($outcome.SuggestedOutcome -ne 'Needs review') { throw "Expected 'Needs review' but got '$($outcome.SuggestedOutcome)'." }
		if (@($outcome.UnassessedChecks).Count -ne 8) { throw "Expected 8 unassessed checks but got $(@($outcome.UnassessedChecks).Count)." }
	}

	It 'collects every failure instead of stopping at the first' -TestCases @(@{ Checks = @(New-TestCheckSet -Status $allFail) }) {
		param($Checks)
		$outcome = Get-ComputerLifecycleOutcome -CheckResult $Checks
		if (@($outcome.Reasons).Count -ne 8) { throw "Expected 8 reasons but got $(@($outcome.Reasons).Count)." }
	}

	It 'lists the unassessed checks and keeps warn reasons for Needs review' -TestCases @(@{ Checks = @(New-TestCheckSet -Status @{ Health = 'Unknown'; Warranty = 'Unknown'; Age = 'Warn' }) }) {
		param($Checks)
		$outcome = Get-ComputerLifecycleOutcome -CheckResult $Checks
		$unassessed = @($outcome.UnassessedChecks) -join ','
		if ($unassessed -ne 'Health,Warranty') { throw "Expected 'Health,Warranty' but got '$unassessed'." }
		$reasons = @($outcome.Reasons) -join ' | '
		if ($reasons -notmatch 'Not assessed - Health') { throw "Reasons do not name Health: $reasons" }
		if ($reasons -notmatch 'Age: Age is Warn') { throw "Reasons do not keep the Age warning: $reasons" }
	}

	It 'only lists the failures as reasons for Replace now' -TestCases @(@{ Checks = @(New-TestCheckSet -Status @{ Memory = 'Fail'; Age = 'Warn'; Health = 'Unknown' }) }) {
		param($Checks)
		$outcome = Get-ComputerLifecycleOutcome -CheckResult $Checks
		$reasons = @($outcome.Reasons) -join ' | '
		if ($reasons -ne 'Memory: Memory is Fail') { throw "Unexpected reasons: $reasons" }
	}

	It 'accepts check results from the pipeline' -TestCases @(@{ Checks = @(New-TestCheckSet -Status @{ Age = 'Warn' }) }) {
		param($Checks)
		$outcome = $Checks | Get-ComputerLifecycleOutcome
		if ($outcome.SuggestedOutcome -ne 'Plan to replace') { throw "Expected 'Plan to replace' but got '$($outcome.SuggestedOutcome)'." }
	}

	It 'honors a custom -RequiredCheck and -SoftCheck list' -TestCases @(@{ Checks = @(New-TestCheckSet -Status @{ Memory = 'Unknown' } -Omit 'Windows11', 'BootDrive', 'OSDrive', 'Health', 'RepeatTickets', 'Warranty') }) {
		param($Checks)
		$strict = Get-ComputerLifecycleOutcome -CheckResult $Checks -RequiredCheck Age, Memory
		if ($strict.SuggestedOutcome -ne 'Needs review') { throw "Expected 'Needs review' but got '$($strict.SuggestedOutcome)'." }
		$passing = @($Checks | Where-Object { $_.Name -eq 'Age' })
		$keep = Get-ComputerLifecycleOutcome -CheckResult $passing -RequiredCheck Age
		if ($keep.SuggestedOutcome -ne 'Keep') { throw "Expected 'Keep' but got '$($keep.SuggestedOutcome)'." }
		$warned = @([pscustomobject]@{ Name = 'Age'; Status = 'Warn'; Detail = 'old' }) + @($Checks | Where-Object { $_.Name -eq 'Memory' })
		$soft = Get-ComputerLifecycleOutcome -CheckResult $warned -RequiredCheck Age, Memory -SoftCheck Memory
		if ($soft.SuggestedOutcome -ne 'Plan to replace') { throw "Expected 'Plan to replace' but got '$($soft.SuggestedOutcome)'." }
	}
}

Describe 'Get-ComputerLifecycleAgeBasis' {
	It 'uses <Expected> when <Case>' -TestCases @(
		@{ Case = 'a purchase date is supplied'; Data = [pscustomobject]@{ PurchaseDate = '2022-05-01'; ShipDate = '2022-04-01'; BiosReleaseDate = '2021-01-01' }; Expected = 'PurchaseDate'; Date = '2022-05-01'; Estimate = $false },
		@{ Case = 'only a ship date is exact'; Data = [pscustomobject]@{ ShipDate = '2022-04-01'; BiosReleaseDate = '2021-01-01' }; Expected = 'ShipDate'; Date = '2022-04-01'; Estimate = $false },
		@{ Case = 'the BIOS date is the earliest estimate'; Data = [pscustomobject]@{ BiosReleaseDate = '2019-03-02'; EarliestOSInstallDate = '2020-06-01'; OSInstallDate = '2023-01-01' }; Expected = 'BiosReleaseDate'; Date = '2019-03-02'; Estimate = $true },
		@{ Case = 'an OS install predates an updated BIOS'; Data = [pscustomobject]@{ BiosReleaseDate = '2024-08-01'; EarliestOSInstallDate = '2020-06-01'; OSInstallDate = '2023-01-01' }; Expected = 'OSInstallDate'; Date = '2020-06-01'; Estimate = $true },
		@{ Case = 'the date is a DateTime value'; Data = [pscustomobject]@{ PurchaseDate = (New-Object System.DateTime 2021, 7, 4) }; Expected = 'PurchaseDate'; Date = '2021-07-04'; Estimate = $false },
		@{ Case = 'the purchase date is in the future'; Data = [pscustomobject]@{ PurchaseDate = '2031-01-01'; BiosReleaseDate = '2022-02-02' }; Expected = 'BiosReleaseDate'; Date = '2022-02-02'; Estimate = $true },
		@{ Case = 'the dates are not usable'; Data = [pscustomobject]@{ PurchaseDate = 'not a date'; BiosReleaseDate = '1980-01-01' }; Expected = 'Unknown'; Date = ''; Estimate = $false },
		@{ Case = 'no data is supplied'; Data = $null; Expected = 'Unknown'; Date = ''; Estimate = $false }
	) {
		param($Case, $Data, $Expected, $Date, $Estimate)
		$basis = Get-ComputerLifecycleAgeBasis -Data $Data -AsOf (New-Object System.DateTime 2026, 1, 1)
		if ($basis.Basis -ne $Expected) { throw "Expected basis '$Expected' but got '$($basis.Basis)'." }
		$actual = ''
		if ($null -ne $basis.Date) { $actual = $basis.Date.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture) }
		if ($actual -ne $Date) { throw "Expected date '$Date' but got '$actual'." }
		if ($basis.IsEstimate -ne $Estimate) { throw "Expected IsEstimate $Estimate but got $($basis.IsEstimate)." }
	}
}

Describe 'Get-ComputerLifecycleIdentity' {
	It 'looks up by <Source> when <Case>' -TestCases @(
		@{ Case = 'the motherboard is reported'; Data = [pscustomobject]@{ Manufacturer = 'Dell Inc.'; Model = 'Latitude 5420'; SerialNumber = '1234ABC'; BaseBoardManufacturer = 'Dell Inc.'; BaseBoardProduct = '0X8DXD' }; Source = 'Motherboard'; Lookup = 'Dell Inc. 0X8DXD'; Model = 'Dell Inc. Latitude 5420'; Serial = '1234ABC' },
		@{ Case = 'the motherboard is a placeholder'; Data = [pscustomobject]@{ Manufacturer = 'LENOVO'; Model = '20XW0026US'; SerialNumber = 'PF12345'; BaseBoardManufacturer = 'Default string'; BaseBoardProduct = 'Default string' }; Source = 'ComputerModel'; Lookup = 'LENOVO 20XW0026US'; Model = 'LENOVO 20XW0026US'; Serial = 'PF12345' },
		@{ Case = 'the motherboard is missing and the model names the maker'; Data = [pscustomobject]@{ Manufacturer = 'HP'; Model = 'HP EliteBook 840 G8'; SerialNumber = 'To be filled by O.E.M.' }; Source = 'ComputerModel'; Lookup = 'HP EliteBook 840 G8'; Model = 'HP EliteBook 840 G8'; Serial = '' },
		@{ Case = 'only a board maker is reported'; Data = [pscustomobject]@{ Manufacturer = 'System manufacturer'; Model = 'System Product Name'; SerialNumber = 'System Serial Number'; BaseBoardManufacturer = 'ASUSTeK COMPUTER INC.'; BaseBoardProduct = '' }; Source = 'Unknown'; Lookup = ''; Model = ''; Serial = '' },
		@{ Case = 'no data is supplied'; Data = $null; Source = 'Unknown'; Lookup = ''; Model = ''; Serial = '' }
	) {
		param($Case, $Data, $Source, $Lookup, $Model, $Serial)
		$identity = Get-ComputerLifecycleIdentity -Data $Data
		if ($identity.LookupSource -ne $Source) { throw "Expected source '$Source' but got '$($identity.LookupSource)'." }
		if ($identity.LookupModel -ne $Lookup) { throw "Expected lookup model '$Lookup' but got '$($identity.LookupModel)'." }
		if ($identity.ComputerModel -ne $Model) { throw "Expected computer model '$Model' but got '$($identity.ComputerModel)'." }
		if ($identity.SerialNumber -ne $Serial) { throw "Expected serial '$Serial' but got '$($identity.SerialNumber)'." }
	}
}

Describe 'Lifecycle check helpers' {
	It 'Age detail <Expected> when <Case>' -TestCases @(
		@{ Case = 'the age is an estimate'; Data = [pscustomobject]@{ BiosReleaseDate = '2021-06-01'; SerialNumber = 'ABC1234' }; Pattern = 'an estimate; look up serial number ABC1234 for the purchase date$'; Expected = 'gives the serial number' },
		@{ Case = 'the age is an estimate and the serial is a placeholder'; Data = [pscustomobject]@{ BiosReleaseDate = '2021-06-01'; SerialNumber = 'Default string' }; Pattern = 'an estimate$'; Expected = 'omits the serial number' },
		@{ Case = 'the purchase date is known'; Data = [pscustomobject]@{ PurchaseDate = '2021-06-01'; SerialNumber = 'ABC1234' }; Pattern = 'based on PurchaseDate 2021-06-01$'; Expected = 'omits the serial number' }
	) {
		param($Case, $Data, $Pattern, $Expected)
		$check = Get-ComputerLifecycleCheckAge -Data $Data -AsOf (New-Object System.DateTime 2026, 1, 1)
		if ($check.Detail -notmatch $Pattern) { throw "Unexpected detail: $($check.Detail)" }
	}

	It 'Windows11 detail leaves out the model to research when <Case>' -TestCases @(
		@{ Case = 'the check passes'; Data = (New-TestFacts) },
		@{ Case = 'the CPU fails'; Data = (New-TestFacts -Override @{ CpuName = 'Intel(R) Core(TM) i5-6500 CPU @ 3.20GHz'; SecureBootEnabled = $false }) },
		@{ Case = 'only the CPU is unrecognized'; Data = (New-TestFacts -Override @{ CpuName = 'Intel(R) Celeron(R) N4020 CPU @ 1.10GHz' }) }
	) {
		param($Case, $Data)
		$check = Get-ComputerLifecycleCheckWindows11 -Data $Data
		if ($check.Detail -match 'Research firmware settings') { throw "Did not expect a research hint: $($check.Detail)" }
	}

	It 'Age is <Expected> when <Case>' -TestCases @(
		@{ Case = 'bought 5.6 years ago'; Data = [pscustomobject]@{ PurchaseDate = '2020-06-01' }; Expected = 'Fail' },
		@{ Case = 'bought exactly 5 years ago'; Data = [pscustomobject]@{ PurchaseDate = '2021-01-01' }; Expected = 'Warn' },
		@{ Case = 'bought 4.6 years ago'; Data = [pscustomobject]@{ PurchaseDate = '2021-06-01' }; Expected = 'Warn' },
		@{ Case = 'bought exactly 4 years ago'; Data = [pscustomobject]@{ PurchaseDate = '2022-01-01' }; Expected = 'Warn' },
		@{ Case = 'bought 3 years ago'; Data = [pscustomobject]@{ PurchaseDate = '2023-01-01' }; Expected = 'Pass' },
		@{ Case = 'only an old BIOS date is known'; Data = [pscustomobject]@{ BiosReleaseDate = '2018-01-01' }; Expected = 'Fail' },
		@{ Case = 'no date is known'; Data = [pscustomobject]@{ PurchaseDate = $null }; Expected = 'Unknown' },
		@{ Case = 'no data is supplied'; Data = $null; Expected = 'Unknown' }
	) {
		param($Case, $Data, $Expected)
		$check = Get-ComputerLifecycleCheckAge -Data $Data -AsOf (New-Object System.DateTime 2026, 1, 1)
		if ($check.Name -ne 'Age') { throw "Unexpected name '$($check.Name)'." }
		if ($check.Status -ne $Expected) { throw "Expected '$Expected' but got '$($check.Status)' ($($check.Detail))." }
	}

	It 'Cpu is <Expected> for <Cpu>' -TestCases @(
		@{ Cpu = 'Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz'; Expected = 'Pass' },
		@{ Cpu = 'Intel(R) Core(TM) i7-8700 CPU @ 3.20GHz'; Expected = 'Pass' },
		@{ Cpu = 'Intel(R) Core(TM) i5-10210U CPU @ 1.60GHz'; Expected = 'Pass' },
		@{ Cpu = 'Intel(R) Core(TM) i7-1065G7 CPU @ 1.30GHz'; Expected = 'Pass' },
		@{ Cpu = '11th Gen Intel(R) Core(TM) i5-1135G7 @ 2.40GHz'; Expected = 'Pass' },
		@{ Cpu = '12th Gen Intel(R) Core(TM) i5-1235U'; Expected = 'Pass' },
		@{ Cpu = '13th Gen Intel(R) Core(TM) i9-13900K'; Expected = 'Pass' },
		@{ Cpu = 'Intel(R) Core(TM) m3-8100Y CPU @ 1.10GHz'; Expected = 'Pass' },
		@{ Cpu = 'Intel(R) Core(TM) Ultra 7 155H'; Expected = 'Pass' },
		@{ Cpu = 'Intel(R) Core(TM) 5 120U'; Expected = 'Pass' },
		@{ Cpu = 'Intel(R) Core(TM) i3-N305'; Expected = 'Pass' },
		@{ Cpu = 'Intel(R) N100'; Expected = 'Pass' },
		@{ Cpu = 'Intel(R) Core(TM) i7-7700 CPU @ 3.60GHz'; Expected = 'Fail' },
		@{ Cpu = 'Intel(R) Core(TM) i5-7200U CPU @ 2.50GHz'; Expected = 'Fail' },
		@{ Cpu = 'Intel(R) Core(TM) i5-6500 CPU @ 3.20GHz'; Expected = 'Fail' },
		@{ Cpu = 'Intel(R) Core(TM) i7-4790 CPU @ 3.60GHz'; Expected = 'Fail' },
		@{ Cpu = 'Intel(R) Core(TM) i5-2400 CPU @ 3.10GHz'; Expected = 'Fail' },
		@{ Cpu = 'Intel(R) Core(TM) i7 CPU 920 @ 2.67GHz'; Expected = 'Fail' },
		@{ Cpu = 'Intel(R) Core(TM) m3-7Y30 CPU @ 1.00GHz'; Expected = 'Fail' },
		@{ Cpu = 'Intel(R) Core(TM) i5-7Y54 CPU @ 1.20GHz'; Expected = 'Fail' },
		@{ Cpu = 'Intel(R) Core(TM)2 Duo CPU E8400 @ 3.00GHz'; Expected = 'Fail' },
		@{ Cpu = 'Intel(R) Xeon(R) CPU E5-2670 v3 @ 2.30GHz'; Expected = 'Fail' },
		@{ Cpu = 'AMD Ryzen 5 2600 Six-Core Processor'; Expected = 'Pass' },
		@{ Cpu = 'AMD Ryzen 5 3500U with Radeon Vega Mobile Gfx'; Expected = 'Pass' },
		@{ Cpu = 'AMD Ryzen 7 PRO 5850U with Radeon Graphics'; Expected = 'Pass' },
		@{ Cpu = 'AMD Ryzen 7 5700X3D 8-Core Processor'; Expected = 'Pass' },
		@{ Cpu = 'AMD Ryzen Threadripper PRO 3955WX 16-Cores'; Expected = 'Pass' },
		@{ Cpu = 'AMD Ryzen 5 220 w/ Radeon 740M Graphics'; Expected = 'Pass' },
		@{ Cpu = 'AMD Ryzen AI 9 HX 370 w/ Radeon 890M'; Expected = 'Pass' },
		@{ Cpu = 'AMD Ryzen 7 1700 Eight-Core Processor'; Expected = 'Fail' },
		@{ Cpu = 'AMD Ryzen 3 PRO 1300 Quad-Core Processor'; Expected = 'Fail' },
		@{ Cpu = 'AMD Ryzen Threadripper 1950X 16-Core Processor'; Expected = 'Fail' },
		@{ Cpu = 'AMD FX(tm)-8350 Eight-Core Processor'; Expected = 'Fail' },
		@{ Cpu = 'AMD A10-9700 RADEON R7, 10 COMPUTE CORES 4C+6G'; Expected = 'Fail' },
		@{ Cpu = 'Snapdragon(R) X Elite - X1E80100 - Qualcomm(R) Oryon(TM) CPU'; Expected = 'Pass' },
		@{ Cpu = 'Intel(R) Celeron(R) N4020 CPU @ 1.10GHz'; Expected = 'Unknown' },
		@{ Cpu = 'Intel(R) Xeon(R) W-2245 CPU @ 3.90GHz'; Expected = 'Unknown' },
		@{ Cpu = 'AMD Athlon Silver 3050U with Radeon Graphics'; Expected = 'Unknown' },
		@{ Cpu = 'QEMU Virtual CPU version 2.5+'; Expected = 'Unknown' },
		@{ Cpu = ''; Expected = 'Unknown' }
	) {
		param($Cpu, $Expected)
		$check = Get-ComputerLifecycleCheckCpu -Data ([pscustomobject]@{ CpuName = $Cpu })
		if ($check.Status -ne $Expected) { throw "Expected '$Expected' but got '$($check.Status)' ($($check.Detail))." }
	}

	It 'Windows11 is <Expected> when <Case>' -TestCases @(
		@{ Case = 'CPU, TPM 2.0 and Secure Boot are all good'; Data = (New-TestFacts); Expected = 'Pass' },
		@{ Case = 'the CPU is too old'; Data = (New-TestFacts -Override @{ CpuName = 'Intel(R) Core(TM) i5-6500 CPU @ 3.20GHz' }); Expected = 'Fail' },
		@{ Case = 'the TPM is version 1.2'; Data = (New-TestFacts -Override @{ TpmSpecVersion = '1.2, 2, 3' }); Expected = 'Fail' },
		@{ Case = 'the CPU is too old and no TPM is detected'; Data = (New-TestFacts -Override @{ CpuName = 'Intel(R) Core(TM) i7-4790 CPU @ 3.60GHz'; TpmPresent = $false; TpmSpecVersion = $null }); Expected = 'Fail' },
		@{ Case = 'no TPM is detected on a supported CPU'; Data = (New-TestFacts -Override @{ TpmPresent = $false; TpmSpecVersion = $null }); Expected = 'Unknown' },
		@{ Case = 'the TPM state was not collected'; Data = (New-TestFacts -Override @{ TpmPresent = $null; TpmSpecVersion = $null; CollectionErrors = @('Tpm: Access denied') }); Expected = 'Unknown' },
		@{ Case = 'a TPM is present without a version'; Data = (New-TestFacts -Override @{ TpmSpecVersion = '' }); Expected = 'Unknown' },
		@{ Case = 'Secure Boot is off'; Data = (New-TestFacts -Override @{ SecureBootEnabled = $false }); Expected = 'Unknown' },
		@{ Case = 'Secure Boot was not collected'; Data = (New-TestFacts -Override @{ SecureBootEnabled = $null }); Expected = 'Unknown' },
		@{ Case = 'the machine boots in legacy BIOS mode'; Data = (New-TestFacts -Override @{ FirmwareType = 'BIOS'; SecureBootEnabled = $false }); Expected = 'Unknown' },
		@{ Case = 'the firmware type was not collected'; Data = (New-TestFacts -Override @{ FirmwareType = $null; SecureBootEnabled = $null }); Expected = 'Unknown' },
		@{ Case = 'the CPU is not recognized'; Data = (New-TestFacts -Override @{ CpuName = 'Intel(R) Celeron(R) N4020 CPU @ 1.10GHz' }); Expected = 'Unknown' },
		@{ Case = 'no data is supplied'; Data = $null; Expected = 'Unknown' }
	) {
		param($Case, $Data, $Expected)
		$check = Get-ComputerLifecycleCheckWindows11 -Data $Data
		if ($check.Name -ne 'Windows11') { throw "Unexpected name '$($check.Name)'." }
		if ($check.Status -ne $Expected) { throw "Expected '$Expected' but got '$($check.Status)' ($($check.Detail))." }
	}

	It 'Memory is <Expected> when <Case>' -TestCases @(
		@{ Case = '8 GB is installed'; Data = [pscustomobject]@{ MemoryInstalledGB = 8 }; Expected = 'Fail' },
		@{ Case = '12 GB is installed'; Data = [pscustomobject]@{ MemoryInstalledGB = 12 }; Expected = 'Fail' },
		@{ Case = '16 GB is installed'; Data = [pscustomobject]@{ MemoryInstalledGB = 16; MemoryVisibleGB = 13.9 }; Expected = 'Pass' },
		@{ Case = '32 GB is installed'; Data = [pscustomobject]@{ MemoryInstalledGB = 32 }; Expected = 'Pass' },
		@{ Case = 'the value is a string'; Data = [pscustomobject]@{ MemoryInstalledGB = '16' }; Expected = 'Pass' },
		@{ Case = 'only 15.8 GB usable is known'; Data = [pscustomobject]@{ MemoryInstalledGB = $null; MemoryVisibleGB = 15.8 }; Expected = 'Pass' },
		@{ Case = 'only 7.9 GB usable is known'; Data = [pscustomobject]@{ MemoryInstalledGB = $null; MemoryVisibleGB = 7.9 }; Expected = 'Fail' },
		@{ Case = 'nothing was collected'; Data = [pscustomobject]@{ MemoryInstalledGB = $null }; Expected = 'Unknown' },
		@{ Case = 'no data is supplied'; Data = $null; Expected = 'Unknown' }
	) {
		param($Case, $Data, $Expected)
		$check = Get-ComputerLifecycleCheckMemory -Data $Data
		if ($check.Status -ne $Expected) { throw "Expected '$Expected' but got '$($check.Status)' ($($check.Detail))." }
	}

	It 'BootDrive is <Expected> when <Case>' -TestCases @(
		@{ Case = 'the boot disk is an HDD'; Data = [pscustomobject]@{ BootDiskMediaType = 'HDD'; BootDiskBusType = 'SATA' }; Expected = 'Fail' },
		@{ Case = 'the boot disk is a SATA SSD'; Data = [pscustomobject]@{ BootDiskMediaType = 'SSD'; BootDiskBusType = 'SATA' }; Expected = 'Pass' },
		@{ Case = 'the media type is unspecified on NVMe'; Data = [pscustomobject]@{ BootDiskMediaType = 'Unspecified'; BootDiskBusType = 'NVMe' }; Expected = 'Pass' },
		@{ Case = 'the media type is unspecified behind RAID'; Data = [pscustomobject]@{ BootDiskMediaType = 'Unspecified'; BootDiskBusType = 'RAID' }; Expected = 'Unknown' },
		@{ Case = 'nothing was collected'; Data = [pscustomobject]@{ BootDiskMediaType = $null; CollectionErrors = @('Disks: Access denied') }; Expected = 'Unknown' },
		@{ Case = 'no data is supplied'; Data = $null; Expected = 'Unknown' }
	) {
		param($Case, $Data, $Expected)
		$check = Get-ComputerLifecycleCheckBootDrive -Data $Data
		if ($check.Status -ne $Expected) { throw "Expected '$Expected' but got '$($check.Status)' ($($check.Detail))." }
	}

	It 'OSDrive is <Expected> when <Case>' -TestCases @(
		@{ Case = 'it is 237 GB with 42% free'; Data = [pscustomobject]@{ OSDriveSizeGB = 237; OSDriveFreeGB = 100 }; Expected = 'Pass' },
		@{ Case = 'it is exactly 200 GB with exactly 20% free'; Data = [pscustomobject]@{ OSDriveSizeGB = 200; OSDriveFreeGB = 40 }; Expected = 'Pass' },
		@{ Case = 'it is only 119 GB'; Data = [pscustomobject]@{ OSDriveSizeGB = 119; OSDriveFreeGB = 80 }; Expected = 'Fail' },
		@{ Case = 'it has only 11% free'; Data = [pscustomobject]@{ OSDriveSizeGB = 465; OSDriveFreeGB = 50 }; Expected = 'Fail' },
		@{ Case = 'it is small and nearly full'; Data = [pscustomobject]@{ OSDriveSizeGB = 119; OSDriveFreeGB = 5 }; Expected = 'Fail' },
		@{ Case = 'it is small and free space is unknown'; Data = [pscustomobject]@{ OSDriveSizeGB = 119; OSDriveFreeGB = $null }; Expected = 'Fail' },
		@{ Case = 'it is large and free space is unknown'; Data = [pscustomobject]@{ OSDriveSizeGB = 465; OSDriveFreeGB = $null }; Expected = 'Unknown' },
		@{ Case = 'nothing was collected'; Data = [pscustomobject]@{ OSDriveSizeGB = $null }; Expected = 'Unknown' },
		@{ Case = 'no data is supplied'; Data = $null; Expected = 'Unknown' }
	) {
		param($Case, $Data, $Expected)
		$check = Get-ComputerLifecycleCheckOSDrive -Data $Data
		if ($check.Status -ne $Expected) { throw "Expected '$Expected' but got '$($check.Status)' ($($check.Detail))." }
	}

	It 'Health is <Expected> when <Case>' -TestCases @(
		@{ Case = 'every disk is healthy'; Data = [pscustomobject]@{ PhysicalDiskName = @('A', 'B'); PhysicalDiskBusType = @('NVMe', 'SATA'); PhysicalDiskHealthStatus = @('Healthy', 'Healthy'); SmartPredictFailure = $false }; Expected = 'Pass' },
		@{ Case = 'a disk reports Warning'; Data = [pscustomobject]@{ PhysicalDiskName = @('A', 'B'); PhysicalDiskBusType = @('NVMe', 'SATA'); PhysicalDiskHealthStatus = @('Healthy', 'Warning') }; Expected = 'Fail' },
		@{ Case = 'a disk reports Unhealthy'; Data = [pscustomobject]@{ PhysicalDiskName = @('A'); PhysicalDiskBusType = @('SATA'); PhysicalDiskHealthStatus = @('Unhealthy') }; Expected = 'Fail' },
		@{ Case = 'SMART predicts a failure'; Data = [pscustomobject]@{ PhysicalDiskName = @('A'); PhysicalDiskBusType = @('SATA'); PhysicalDiskHealthStatus = @('Healthy'); SmartPredictFailure = $true }; Expected = 'Fail' },
		@{ Case = 'only a USB disk is unhealthy'; Data = [pscustomobject]@{ PhysicalDiskName = @('A', 'Stick'); PhysicalDiskBusType = @('NVMe', 'USB'); PhysicalDiskHealthStatus = @('Healthy', 'Unhealthy') }; Expected = 'Pass' },
		@{ Case = 'a single disk is healthy (scalar values)'; Data = [pscustomobject]@{ PhysicalDiskName = 'A'; PhysicalDiskBusType = 'NVMe'; PhysicalDiskHealthStatus = 'Healthy' }; Expected = 'Pass' },
		@{ Case = 'only SMART reported, with no failure'; Data = [pscustomobject]@{ PhysicalDiskHealthStatus = @(); SmartPredictFailure = $false }; Expected = 'Pass' },
		@{ Case = 'a disk does not report its health'; Data = [pscustomobject]@{ PhysicalDiskName = @('A'); PhysicalDiskBusType = @('RAID'); PhysicalDiskHealthStatus = @('Unknown') }; Expected = 'Unknown' },
		@{ Case = 'nothing was collected'; Data = [pscustomobject]@{ PhysicalDiskHealthStatus = @(); SmartPredictFailure = $null; CollectionErrors = @('Disks: Access denied') }; Expected = 'Unknown' },
		@{ Case = 'no data is supplied'; Data = $null; Expected = 'Unknown' }
	) {
		param($Case, $Data, $Expected)
		$check = Get-ComputerLifecycleCheckHealth -Data $Data
		if ($check.Status -ne $Expected) { throw "Expected '$Expected' but got '$($check.Status)' ($($check.Detail))." }
	}

	It 'RepeatTickets is <Expected> when <Case>' -TestCases @(
		@{ Case = 'no count is supplied'; Data = [pscustomobject]@{ RepeatTicketCount = $null }; Threshold = 3; Expected = 'Unknown' },
		@{ Case = 'the count is not a number'; Data = [pscustomobject]@{ RepeatTicketCount = 'several' }; Threshold = 3; Expected = 'Unknown' },
		@{ Case = 'there are no tickets'; Data = [pscustomobject]@{ RepeatTicketCount = 0 }; Threshold = 3; Expected = 'Pass' },
		@{ Case = 'there are 2 tickets'; Data = [pscustomobject]@{ RepeatTicketCount = 2 }; Threshold = 3; Expected = 'Pass' },
		@{ Case = 'there are 3 tickets'; Data = [pscustomobject]@{ RepeatTicketCount = 3 }; Threshold = 3; Expected = 'Fail' },
		@{ Case = 'there are 2 tickets and the threshold is 2'; Data = [pscustomobject]@{ RepeatTicketCount = 2 }; Threshold = 2; Expected = 'Fail' },
		@{ Case = 'no data is supplied'; Data = $null; Threshold = 3; Expected = 'Unknown' }
	) {
		param($Case, $Data, $Threshold, $Expected)
		$check = Get-ComputerLifecycleCheckRepeatTickets -Data $Data -Threshold $Threshold
		if ($check.Status -ne $Expected) { throw "Expected '$Expected' but got '$($check.Status)' ($($check.Detail))." }
	}

	It 'Warranty is <Expected> when <Case>' -TestCases @(
		@{ Case = 'the warranty has ended'; Data = [pscustomobject]@{ WarrantyEndDate = '2025-06-30' }; Expected = 'Warn' },
		@{ Case = 'the warranty is still running'; Data = [pscustomobject]@{ WarrantyEndDate = '2027-06-30' }; Expected = 'Pass' },
		@{ Case = 'the warranty ends today'; Data = [pscustomobject]@{ WarrantyEndDate = '2026-01-01' }; Expected = 'Pass' },
		@{ Case = 'the end date is a DateTime value'; Data = [pscustomobject]@{ WarrantyEndDate = (New-Object System.DateTime 2024, 2, 29) }; Expected = 'Warn' },
		@{ Case = 'the end date is unknown'; Data = [pscustomobject]@{ WarrantyEndDate = $null; WarrantyLookupNote = 'No lookup.' }; Expected = 'Unknown' },
		@{ Case = 'the end date is not a date'; Data = [pscustomobject]@{ WarrantyEndDate = 'soon' }; Expected = 'Unknown' },
		@{ Case = 'no data is supplied'; Data = $null; Expected = 'Unknown' }
	) {
		param($Case, $Data, $Expected)
		$check = Get-ComputerLifecycleCheckWarranty -Data $Data -AsOf (New-Object System.DateTime 2026, 1, 1)
		if ($check.Status -ne $Expected) { throw "Expected '$Expected' but got '$($check.Status)' ($($check.Detail))." }
	}

	It 'WarrantyInfo returns a note and no dates when <Case>' -TestCases @(
		@{ Case = 'the manufacturer has no lookup'; Manufacturer = 'LENOVO'; Serial = 'PF12345' },
		@{ Case = 'the Dell service tag is malformed'; Manufacturer = 'Dell Inc.'; Serial = 'AB&x=1' },
		@{ Case = 'nothing is supplied'; Manufacturer = ''; Serial = '' }
	) {
		param($Case, $Manufacturer, $Serial)
		$info = Get-ComputerLifecycleWarrantyInfo -Manufacturer $Manufacturer -SerialNumber $Serial
		if ($info.WarrantyEndDate) { throw "Did not expect a warranty end date: $($info.WarrantyEndDate)" }
		if (-not $info.Note) { throw 'Expected a note explaining why there is no warranty data.' }
	}
}

Describe 'Get-ComputerLifecycleAssessment' {
	It 'suggests "<Expected>" when <Case>' -TestCases @(
		@{ Case = 'a healthy two year old computer is in warranty'; Data = (New-TestFacts); Expected = 'Keep' },
		@{ Case = 'ticket history is missing'; Data = (New-TestFacts -Override @{ RepeatTicketCount = $null }); Expected = 'Needs review' },
		@{ Case = 'warranty is unknown on a young computer'; Data = (New-TestFacts -Override @{ WarrantyEndDate = $null }); Expected = 'Needs review' },
		@{ Case = 'it has 8 GB of RAM'; Data = (New-TestFacts -Override @{ MemoryInstalledGB = 8 }); Expected = 'Replace now' },
		@{ Case = 'it boots from a hard disk'; Data = (New-TestFacts -Override @{ BootDiskMediaType = 'HDD'; BootDiskBusType = 'SATA' }); Expected = 'Replace now' },
		@{ Case = 'it is six years old'; Data = (New-TestFacts -Override @{ PurchaseDate = (& $script:Years 6) }); Expected = 'Replace now' },
		@{ Case = 'it has four repeat tickets'; Data = (New-TestFacts -Override @{ RepeatTicketCount = 4 }); Expected = 'Replace now' },
		@{ Case = 'it is four and a half years old'; Data = (New-TestFacts -Override @{ PurchaseDate = (& $script:Years 4.5) }); Expected = 'Plan to replace' },
		@{ Case = 'it is out of warranty'; Data = (New-TestFacts -Override @{ WarrantyEndDate = (& $script:Years 0.5) }); Expected = 'Plan to replace' },
		@{ Case = 'it is four and a half years old with unknown warranty'; Data = (New-TestFacts -Override @{ PurchaseDate = (& $script:Years 4.5); WarrantyEndDate = $null }); Expected = 'Plan to replace' },
		@{ Case = 'Secure Boot is off'; Data = (New-TestFacts -Override @{ SecureBootEnabled = $false }); Expected = 'Needs review' },
		@{ Case = 'the facts arrive as a hashtable'; Data = @{ CpuName = 'Intel(R) Core(TM) i5-6500 CPU @ 3.20GHz'; ComputerName = 'HASHPC' }; Expected = 'Replace now' },
		@{ Case = 'the input is not lifecycle data'; Data = [pscustomobject]@{ Foo = 'Bar' }; Expected = 'Needs review' },
		@{ Case = 'the input is a number'; Data = 42; Expected = 'Needs review' }
	) {
		param($Case, $Data, $Expected)
		$row = @(Get-ComputerLifecycleAssessment -InputObject $Data -SkipWarrantyLookup)
		if ($row.Count -ne 1) { throw "Expected 1 row but got $($row.Count)." }
		if ($row[0].SuggestedOutcome -ne $Expected) { throw "Expected '$Expected' but got '$($row[0].SuggestedOutcome)' ($($row[0].Reasons))." }
		if (-not $row[0].Reasons) { throw 'Expected the Reasons column to be filled in.' }
	}

	It 'returns the documented columns' -TestCases @(@{ Data = (New-TestFacts) }) {
		param($Data)
		$row = $Data | Get-ComputerLifecycleAssessment -SkipWarrantyLookup
		$columns = @($row.PSObject.Properties | ForEach-Object { $_.Name })
		$expected = @('ComputerName', 'Manufacturer', 'Model', 'Motherboard', 'SerialNumber', 'SuggestedOutcome', 'Reasons', 'AgeBasis')
		foreach ($name in @('Age', 'Windows11', 'Memory', 'BootDrive', 'OSDrive', 'Health', 'RepeatTickets', 'Warranty')) { $expected += "${name}Value"; $expected += "${name}Status" }
		$expected += 'CollectedAt'
		if (($columns -join ',') -ne ($expected -join ',')) { throw "Unexpected columns: $($columns -join ',')" }
		if ($row.ComputerName -ne 'TESTPC') { throw "Unexpected ComputerName '$($row.ComputerName)'." }
		if ($row.AgeBasis -ne 'PurchaseDate') { throw "Unexpected AgeBasis '$($row.AgeBasis)'." }
		if ($row.Motherboard -ne 'Contoso 0X8DXD') { throw "Unexpected Motherboard '$($row.Motherboard)'." }
		if ($row.SerialNumber -ne 'ABC1234') { throw "Unexpected SerialNumber '$($row.SerialNumber)'." }
		if ($row.MemoryValue -ne 16 -or $row.MemoryStatus -ne 'Pass') { throw "Unexpected memory columns: $($row.MemoryValue) $($row.MemoryStatus)" }
	}

	It 'marks an estimated age in AgeBasis' -TestCases @(@{ Data = (New-TestFacts -Override @{ PurchaseDate = $null }) }) {
		param($Data)
		$row = $Data | Get-ComputerLifecycleAssessment -SkipWarrantyLookup
		if ($row.AgeBasis -notmatch '\(estimate\)$') { throw "Unexpected AgeBasis '$($row.AgeBasis)'." }
	}

	It 'names <Expected> in Reasons when <Case>' -TestCases @(
		@{ Case = 'Secure Boot is off'; Data = (New-TestFacts -Override @{ SecureBootEnabled = $false }); Expected = 'motherboard Contoso 0X8DXD \(computer model Contoso TestBook 14\)' },
		@{ Case = 'no TPM is detected'; Data = (New-TestFacts -Override @{ TpmPresent = $false; TpmSpecVersion = $null }); Expected = 'motherboard Contoso 0X8DXD' },
		@{ Case = 'the machine boots in legacy BIOS mode'; Data = (New-TestFacts -Override @{ FirmwareType = 'BIOS'; SecureBootEnabled = $false }); Expected = 'motherboard Contoso 0X8DXD' },
		@{ Case = 'Secure Boot is off and the motherboard is a placeholder'; Data = (New-TestFacts -Override @{ SecureBootEnabled = $false; BaseBoardManufacturer = 'Default string'; BaseBoardProduct = 'To be filled by O.E.M.' }); Expected = 'computer model Contoso TestBook 14 \(motherboard model not reported\)' },
		@{ Case = 'Secure Boot is off and no model is reported'; Data = (New-TestFacts -Override @{ SecureBootEnabled = $false; BaseBoardProduct = $null; Model = 'System Product Name' }); Expected = 'Motherboard and computer model were not reported' }
	) {
		param($Case, $Data, $Expected)
		$row = $Data | Get-ComputerLifecycleAssessment -SkipWarrantyLookup
		if ($row.SuggestedOutcome -ne 'Needs review') { throw "Expected 'Needs review' but got '$($row.SuggestedOutcome)'." }
		if ($row.Reasons -notmatch $Expected) { throw "Reasons do not name the model to research: $($row.Reasons)" }
	}

	It 'gives the serial number in Reasons when an estimated age triggers the outcome' -TestCases @(@{ Data = (New-TestFacts -Override @{ PurchaseDate = $null; BiosReleaseDate = (& $script:Years 4.5); EarliestOSInstallDate = (& $script:Years 4.4) }) }) {
		param($Data)
		$row = $Data | Get-ComputerLifecycleAssessment -SkipWarrantyLookup
		if ($row.SuggestedOutcome -ne 'Plan to replace') { throw "Expected 'Plan to replace' but got '$($row.SuggestedOutcome)' ($($row.Reasons))." }
		if ($row.Reasons -notmatch 'look up serial number ABC1234') { throw "Reasons do not give the serial number: $($row.Reasons)" }
		if ($row.SerialNumber -ne 'ABC1234') { throw "Unexpected SerialNumber '$($row.SerialNumber)'." }
	}

	It 'lets parameters supply the facts that are not on the machine' -TestCases @(@{ Data = (New-TestFacts -Override @{ RepeatTicketCount = $null; WarrantyEndDate = $null; PurchaseDate = $null }) }) {
		param($Data)
		$row = $Data | Get-ComputerLifecycleAssessment -SkipWarrantyLookup -RepeatTicketCount 0 -WarrantyEndDate (Get-Date).AddYears(1) -PurchaseDate (Get-Date).AddYears(-1)
		if ($row.SuggestedOutcome -ne 'Keep') { throw "Expected 'Keep' but got '$($row.SuggestedOutcome)' ($($row.Reasons))." }
		if ($row.AgeBasis -ne 'PurchaseDate') { throw "Unexpected AgeBasis '$($row.AgeBasis)'." }
		$strict = $Data | Get-ComputerLifecycleAssessment -SkipWarrantyLookup -RepeatTicketCount 2 -RepeatTicketThreshold 2 -WarrantyEndDate (Get-Date).AddYears(1)
		if ($strict.SuggestedOutcome -ne 'Replace now') { throw "Expected 'Replace now' but got '$($strict.SuggestedOutcome)'." }
	}

	It 'accepts JSON text, whole or line by line' -TestCases @(@{ Data = @((New-TestFacts), (New-TestFacts -Override @{ ComputerName = 'TESTPC2'; MemoryInstalledGB = 8 })) }) {
		param($Data)
		$single = ($Data[0] | ConvertTo-Json -Compress) | Get-ComputerLifecycleAssessment -SkipWarrantyLookup
		if (@($single).Count -ne 1 -or $single.SuggestedOutcome -ne 'Keep') { throw "Single object JSON gave '$($single.SuggestedOutcome)' ($($single.Reasons))." }
		$rows = @((ConvertTo-Json -InputObject $Data) -split "`r?`n" | Get-ComputerLifecycleAssessment -SkipWarrantyLookup)
		if ($rows.Count -ne 2) { throw "Expected 2 rows but got $($rows.Count)." }
		if ($rows[0].SuggestedOutcome -ne 'Keep' -or $rows[1].SuggestedOutcome -ne 'Replace now') { throw "Unexpected outcomes: $($rows[0].SuggestedOutcome), $($rows[1].SuggestedOutcome)" }
		if ($rows[1].ComputerName -ne 'TESTPC2') { throw "Unexpected ComputerName '$($rows[1].ComputerName)'." }
	}

	It 'returns "Needs review" instead of throwing when <Case>' -TestCases @(
		@{ Case = 'the text is not JSON'; Data = 'this is not json {' },
		@{ Case = 'the input is null'; Data = $null },
		@{ Case = 'the input is an empty string'; Data = '' }
	) {
		param($Case, $Data)
		$row = @($Data | Get-ComputerLifecycleAssessment -SkipWarrantyLookup)
		if ($row.Count -ne 1) { throw "Expected 1 row but got $($row.Count)." }
		if ($row[0].SuggestedOutcome -ne 'Needs review') { throw "Expected 'Needs review' but got '$($row[0].SuggestedOutcome)'." }
		if ($row[0].Reasons -notmatch '^Data collection failed') { throw "Unexpected reasons: $($row[0].Reasons)" }
	}

	It 'returns "Needs review" for a computer that cannot be reached' {
		$row = @(Get-ComputerLifecycleAssessment -ComputerName 'no-such-host.invalid' -SkipWarrantyLookup -WarningAction SilentlyContinue)
		if ($row.Count -ne 1) { throw "Expected 1 row but got $($row.Count)." }
		if ($row[0].ComputerName -ne 'no-such-host.invalid') { throw "Unexpected ComputerName '$($row[0].ComputerName)'." }
		if ($row[0].SuggestedOutcome -ne 'Needs review') { throw "Expected 'Needs review' but got '$($row[0].SuggestedOutcome)'." }
	}
}

Describe 'Get-ComputerLifecycleData' {
	It 'collects facts from this computer without throwing' {
		$data = Get-ComputerLifecycleData
		if ($data.ComputerName -ne $env:COMPUTERNAME) { throw "Unexpected ComputerName '$($data.ComputerName)'." }
		foreach ($name in @('Manufacturer', 'SerialNumber', 'BaseBoardManufacturer', 'BaseBoardProduct', 'CpuName', 'TpmPresent', 'FirmwareType', 'SecureBootEnabled', 'MemoryInstalledGB', 'OSDriveSizeGB', 'BootDiskMediaType', 'PhysicalDiskHealthStatus', 'RepeatTicketCount', 'CollectionErrors')) {
			if (-not $data.PSObject.Properties[$name]) { throw "Missing property '$name'." }
		}
	}

	It 'round trips through JSON into an assessment of this computer' {
		$json = Get-ComputerLifecycleData | ConvertTo-Json -Compress
		$row = @($json | Get-ComputerLifecycleAssessment -SkipWarrantyLookup)
		if ($row.Count -ne 1) { throw "Expected 1 row but got $($row.Count)." }
		if (@('Replace now', 'Plan to replace', 'Keep', 'Needs review') -notcontains $row[0].SuggestedOutcome) { throw "Unexpected outcome '$($row[0].SuggestedOutcome)'." }
		if ($row[0].ComputerName -ne $env:COMPUTERNAME) { throw "Unexpected ComputerName '$($row[0].ComputerName)'." }
		$direct = Get-ComputerLifecycleAssessment -SkipWarrantyLookup
		if ($direct.SuggestedOutcome -ne $row[0].SuggestedOutcome) { throw "Local and JSON outcomes differ: '$($direct.SuggestedOutcome)' and '$($row[0].SuggestedOutcome)'." }
	}
}

# SIG # Begin signature block
# MIIoCgYJKoZIhvcNAQcCoIIn+zCCJ/cCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAY8XXWCl1ITzHN
# 8hGUIvRIIhi23lFXVVpAFXsK2Gu7q6CCIRYwggWNMIIEdaADAgECAhAOmxiO+dAt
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
# IEJi4WtmviZIkvXmxM0/+gea0SGsdXstKzbyPQPoiI7mMA0GCSqGSIb3DQEBAQUA
# BIICAKMcvYfx7SolFfp8SEQhVwSdBAz5Eufztvsvdi/ydBzBm0EmI94LcTizw+zI
# 7jAJTNRs2bdSTDZWE/RnR5S3cWLo7Vl+HT8aW0u/gow11PzNytdsYz/Dz0oIlKU1
# 1anf0jfs1Hojq7nuPRVe+xswH4mnQVOPgZcjXwkl62LqhbboYP/yxTK2BL0XnbDo
# kZdDRJgUt8EWg7xUCM25mBBQkBEfwrqH1j475nv/pKSagKq8XgE9qDqPA81EoNHL
# y0mVJanKKVQzuixB+nLB8JDvevaG3i8L1nPURZ7XUpOs+HJZ1gbpVrPU4x1/gvYG
# f/87h1yN1wYwRYApDR6Syr2T6AeI2wQC8G9yjcNhOfNEvD6g3CZQl1pV0i0o09Y8
# UkvsIvxMGKcXq+Feu0iB5fDSnVzi343R1yRn/sqan3q522E+3W69uQejlae9SsGq
# n5fxI4PiwXS3ABzB85ns4JM0pJCQBJzBa+NEE3crgzeUGbzzfMWmGhnWllN4ld6J
# Cp6AHgqO80KIVSZrgaPvnzeLMXWmuO9HXweved1i+PRw9JHnTFfWJjKDu73eWy2H
# RFwGHBijRCdOV2gw+DGlqrRSgiSFapMGuYutK7rPt8uFHFPjR18PA4NBg+/oBRO3
# VPZ8MgEiJPSuN28A4l68mgkt+nwSILM+4UK+sZJBa7/uPe0uoYIDJjCCAyIGCSqG
# SIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRp
# Z2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVT
# dGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIY
# NTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJ
# KoZIhvcNAQkFMQ8XDTI2MTIxMTIyMTQxNVowLwYJKoZIhvcNAQkEMSIEIEMj56yH
# xlfcuNDPiHSKVzhb6oX5kwYsaCCs0L4JjdMoMA0GCSqGSIb3DQEBAQUABIICAHZ8
# Ta38Jq/7BSmOcIV9/7X7VIpc9Ik3eSNKqzhe1/W1jv3FegYFyEjszI4T2PiIlgsC
# 3fUWd+GCpKVZeauePNzv9Ymse2orZypicLzlpn0MnK4fSbIAl+D9jNGLV6nf2em3
# 2cuzOcuB1Kj8heoieNsJvXNlN6R6EwwONk/1F/xYofKPi3fbYZS1aRv89wSEZkGg
# 6w8BUuqAafdduhfSPK4xhodHTV1PhxyPf2JDjxe3wnTGf2qorFfD0OMapt1jAQQv
# i5/3p7l/fl7Zbz5/ej7lq96KDJoXQ53nMe5IFbE2cj0/Irq3X54NUkgHY5FsrmsF
# z24ZGpLKjjqp2D8w6Ir8T8X6nj1a7iVf31LRQ17JXuRIIFG8JRVfYe9k+wkAeboR
# GiCkXZt2UYkcxUjj/QLQDsBC1h3gCi3Dnzn1LGGX/zLIdUjHn277h4Zv+k+0RXcH
# RJWpn5fzeN7MuzLyLdctzm8pZkfI42IMCLbhmR/2oM/bztHw3yTfiBE/doINvvMT
# gsadHR7C10FLs7oserDTH61sxY6adi2XnJ8WeN189w/Y3zJxP6QTReFmFSfF4ACX
# MfXTCFZoPyrzm0JmHl9Su8q0mVgUpleVxXuovV1VX6OxrWIKgRkay0WrrJB7RHWM
# NDriWoe+kQU5Xi8zN2CmBovB3fEwysYHqOY7GA+g
# SIG # End signature block
