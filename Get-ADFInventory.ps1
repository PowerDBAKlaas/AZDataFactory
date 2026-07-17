<#
.SYNOPSIS
    Inventories an Azure Data Factory instance and flags common configuration/security risks.

.DESCRIPTION
    Audits the factory itself, managed private endpoints, integration runtimes, linked
    services, datasets, pipelines and triggers. Writes one CSV per object type plus a
    Findings.csv with flagged issues to -OutputPath.

    Run once per environment (dev, prod, ...) and diff the CSVs / Findings.csv between
    runs to spot configuration drift. Read-only: no Set-/Remove- cmdlets are used.

.PARAMETER SubscriptionId
    Subscription containing the Data Factory.

.PARAMETER ResourceGroupName
    Resource group of the Data Factory.

.PARAMETER DataFactoryName
    Name of the Data Factory to audit.

.PARAMETER OutputPath
    Folder to write CSV output to. Created if missing.

.EXAMPLE
    .\Get-AdfInventory.ps1 -SubscriptionId $sub -ResourceGroupName rg-data-prod `
        -DataFactoryName adf-prod-weu -OutputPath C:\Audits\adf-prod

.NOTES
    Requires: Az.Accounts, Az.DataFactory (Connect-AzAccount must already have run).
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$SubscriptionId,

    [Parameter(Mandatory)]
    [string]$ResourceGroupName,

    [Parameter(Mandatory)]
    [string]$DataFactoryName,

    [Parameter(Mandatory)]
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$apiVersion            = '2018-06-01'
$runTimestamp           = Get-Date -Format 'yyyy-MM-dd HH:mm'
$findings               = [System.Collections.Generic.List[pscustomobject]]::new()

function Write-Section {
    param([string]$Text)
    Write-Host "`n=== $Text ===" -ForegroundColor Cyan
}

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$ObjectType,
        [Parameter(Mandatory)][string]$ObjectName,
        [Parameter(Mandatory)][ValidateSet('Info', 'Warning', 'Risk')][string]$Severity,
        [Parameter(Mandatory)][string]$Message
    )
    $findings.Add([pscustomobject]@{
        Timestamp  = $runTimestamp
        ObjectType = $ObjectType
        ObjectName = $ObjectName
        Severity   = $Severity
        Message    = $Message
    })
}

function Get-CountSafe {
    param($InputObject)
    if (-not $InputObject) { return 0 }
    return ($InputObject | Measure-Object).Count
}

if (-not (Test-Path -Path $OutputPath)) {
    New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null
}

Write-Section 'Connecting'
$context = Get-AzContext
if (-not $context -or $context.Subscription.Id -ne $SubscriptionId) {
    Set-AzContext -SubscriptionId $SubscriptionId | Out-Null
}

$factoryResourceId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.DataFactory/factories/$DataFactoryName"

# ---------------------------------------------------------------------------
# 1. Factory-level properties (REST call: several properties aren't exposed
#    on the typed PSDataFactory object returned by Get-AzDataFactoryV2)
# ---------------------------------------------------------------------------
Write-Section 'Data Factory properties'
try {
    $factoryRaw = (Invoke-AzRestMethod -Path "$factoryResourceId`?api-version=$apiVersion" -Method GET).Content | ConvertFrom-Json

    $globalParamCount = 0
    if ($factoryRaw.properties.globalParameters) {
        $globalParamCount = ($factoryRaw.properties.globalParameters.PSObject.Properties | Measure-Object).Count
    }

    $managedVNetEnabled = $false
    try {
        $null = Invoke-AzRestMethod -Path "$factoryResourceId/managedVirtualNetworks/default`?api-version=$apiVersion" -Method GET
        $managedVNetEnabled = $true
    } catch { $managedVNetEnabled = $false }

    [pscustomobject]@{
        Name                   = $factoryRaw.name
        Location               = $factoryRaw.location
        IdentityType           = $factoryRaw.identity.type
        PublicNetworkAccess    = $factoryRaw.properties.publicNetworkAccess
        ManagedVNetEnabled     = $managedVNetEnabled
        GitRepoType            = $factoryRaw.properties.repoConfiguration.type
        GitAccountName         = $factoryRaw.properties.repoConfiguration.accountName
        GitProjectName         = $factoryRaw.properties.repoConfiguration.projectName
        GitRepositoryName      = $factoryRaw.properties.repoConfiguration.repositoryName
        GitCollaborationBranch = $factoryRaw.properties.repoConfiguration.collaborationBranch
        CustomerManagedKeyName = $factoryRaw.properties.encryption.keyVaultProperties.keyName
        GlobalParameterCount   = $globalParamCount
        Tags                   = ($factoryRaw.tags | ConvertTo-Json -Compress)
    } | Export-Csv -Path (Join-Path $OutputPath 'Factory.csv') -NoTypeInformation

    if ($factoryRaw.properties.repoConfiguration) {
        Add-Finding -ObjectType 'Factory' -ObjectName $DataFactoryName -Severity 'Info' `
            -Message 'Git integration is configured on this factory (expected for Dev only; Test/Prod should have none).'
    }
    if ($factoryRaw.properties.publicNetworkAccess -eq 'Enabled') {
        Add-Finding -ObjectType 'Factory' -ObjectName $DataFactoryName -Severity 'Warning' -Message 'Public network access is Enabled.'
    }
    if (-not $factoryRaw.identity) {
        Add-Finding -ObjectType 'Factory' -ObjectName $DataFactoryName -Severity 'Risk' -Message 'No managed identity configured.'
    }
}
catch {
    Write-Warning "Failed to read factory properties: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# 2. Managed private endpoints (REST — no dedicated typed cmdlet)
# ---------------------------------------------------------------------------
Write-Section 'Managed private endpoints'
try {
    $mpeRaw = (Invoke-AzRestMethod -Path "$factoryResourceId/managedVirtualNetworks/default/managedPrivateEndpoints`?api-version=$apiVersion" -Method GET).Content | ConvertFrom-Json

    $mpeSummary = foreach ($mpe in $mpeRaw.value) {
        [pscustomobject]@{
            Name              = $mpe.name
            TargetResourceId  = $mpe.properties.privateLinkResourceId
            GroupId           = $mpe.properties.groupId
            ProvisioningState = $mpe.properties.provisioningState
            ConnectionState   = $mpe.properties.connectionState.status
            Description       = $mpe.properties.connectionState.description
        }
    }
    $mpeSummary | Export-Csv -Path (Join-Path $OutputPath 'ManagedPrivateEndpoints.csv') -NoTypeInformation

    foreach ($mpe in $mpeSummary) {
        if ($mpe.ConnectionState -ne 'Approved') {
            Add-Finding -ObjectType 'ManagedPrivateEndpoint' -ObjectName $mpe.Name -Severity 'Risk' `
                -Message "Connection state is '$($mpe.ConnectionState)', not Approved."
        }
    }
}
catch {
    Write-Warning "No managed VNet / private endpoints found, or insufficient permissions: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# 3. Integration runtimes
# ---------------------------------------------------------------------------
Write-Section 'Integration runtimes'
try {
    $irList = Get-AzDataFactoryV2IntegrationRuntime -ResourceGroupName $ResourceGroupName -DataFactoryName $DataFactoryName

    $irSummary = foreach ($ir in $irList) {
        $status = Get-AzDataFactoryV2IntegrationRuntime -ResourceGroupName $ResourceGroupName `
            -DataFactoryName $DataFactoryName -Name $ir.Name -Status

        $nodeCount = Get-CountSafe $status.Nodes

        [pscustomobject]@{
            Name       = $ir.Name
            Type       = $ir.Type
            State      = $status.State
            Version    = $status.Version
            NodeCount  = $nodeCount
            AutoUpdate = $status.AutoUpdate
        }

        if ($ir.Type -eq 'SelfHosted') {
            if ($nodeCount -lt 2) {
                Add-Finding -ObjectType 'IntegrationRuntime' -ObjectName $ir.Name -Severity 'Warning' `
                    -Message 'Self-hosted IR has fewer than 2 nodes (single point of failure).'
            }
            if ($status.AutoUpdate -eq 'Off') {
                Add-Finding -ObjectType 'IntegrationRuntime' -ObjectName $ir.Name -Severity 'Info' `
                    -Message 'Auto-update is Off; confirm patching is managed manually.'
            }
        }
    }
    $irSummary | Export-Csv -Path (Join-Path $OutputPath 'IntegrationRuntimes.csv') -NoTypeInformation
}
catch {
    Write-Warning "Failed to read integration runtimes: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# 4. Linked services — flag likely inline secrets / account-key style auth
# ---------------------------------------------------------------------------
Write-Section 'Linked services'
try {
    $riskyAuthPattern = '(?i)("accountKey"|"password"|pwd=|password=)'
    $lsList = Get-AzDataFactoryV2LinkedService -ResourceGroupName $ResourceGroupName -DataFactoryName $DataFactoryName

    $lsSummary = foreach ($ls in $lsList) {
        $json = $ls.Properties | ConvertTo-Json -Depth 10 -Compress
        $usesManagedIdentity = ($json -match '"type"\s*:\s*"ManagedServiceIdentity"') -or ($json -match 'ServicePrincipal')
        $usesKeyVault        = $json -match 'AzureKeyVaultSecret'
        $flaggedInlineSecret = ($json -match $riskyAuthPattern) -and -not $usesKeyVault

        [pscustomobject]@{
            Name                = $ls.Name
            Type                = $ls.Properties.Type
            ConnectVia          = $ls.Properties.ConnectVia.ReferenceName
            UsesManagedIdentity = $usesManagedIdentity
            UsesKeyVaultSecret  = $usesKeyVault
            FlaggedInlineSecret = $flaggedInlineSecret
        }

        if ($flaggedInlineSecret) {
            Add-Finding -ObjectType 'LinkedService' -ObjectName $ls.Name -Severity 'Risk' `
                -Message 'Possible inline secret / account key (no Key Vault reference detected).'
        }
    }
    $lsSummary | Export-Csv -Path (Join-Path $OutputPath 'LinkedServices.csv') -NoTypeInformation
}
catch {
    Write-Warning "Failed to read linked services: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# 5. Datasets
# ---------------------------------------------------------------------------
Write-Section 'Datasets'
try {
    $dsList = Get-AzDataFactoryV2Dataset -ResourceGroupName $ResourceGroupName -DataFactoryName $DataFactoryName

    $dsSummary = foreach ($ds in $dsList) {
        $paramCount = if ($ds.Properties.Parameters) { $ds.Properties.Parameters.Count } else { 0 }

        [pscustomobject]@{
            Name          = $ds.Name
            Type          = $ds.Properties.Type
            LinkedService = $ds.Properties.LinkedServiceName.ReferenceName
            ParameterCount = $paramCount
        }
    }
    $dsSummary | Export-Csv -Path (Join-Path $OutputPath 'Datasets.csv') -NoTypeInformation
}
catch {
    Write-Warning "Failed to read datasets: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# 6. Pipelines
# ---------------------------------------------------------------------------
Write-Section 'Pipelines'
try {
    $plList = Get-AzDataFactoryV2Pipeline -ResourceGroupName $ResourceGroupName -DataFactoryName $DataFactoryName

    $plSummary = foreach ($pl in $plList) {
        $annotationCount = Get-CountSafe $pl.Properties.Annotations

        [pscustomobject]@{
            Name            = $pl.Name
            Folder          = $pl.Properties.Folder.Name
            ActivityCount   = Get-CountSafe $pl.Properties.Activities
            AnnotationCount = $annotationCount
        }

        if ($annotationCount -eq 0) {
            Add-Finding -ObjectType 'Pipeline' -ObjectName $pl.Name -Severity 'Info' `
                -Message 'No annotations set; harder to filter and group in the Monitor view.'
        }
    }
    $plSummary | Export-Csv -Path (Join-Path $OutputPath 'Pipelines.csv') -NoTypeInformation
}
catch {
    Write-Warning "Failed to read pipelines: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# 7. Triggers
# ---------------------------------------------------------------------------
Write-Section 'Triggers'
try {
    $trList = Get-AzDataFactoryV2Trigger -ResourceGroupName $ResourceGroupName -DataFactoryName $DataFactoryName

    $trSummary = foreach ($tr in $trList) {
        [pscustomobject]@{
            Name         = $tr.Name
            Type         = $tr.Properties.Type
            RuntimeState = $tr.RuntimeState
        }

        if ($tr.RuntimeState -ne 'Started' -and $DataFactoryName -match 'prod') {
            Add-Finding -ObjectType 'Trigger' -ObjectName $tr.Name -Severity 'Warning' `
                -Message "Trigger state is '$($tr.RuntimeState)' in what looks like a production factory."
        }
    }
    $trSummary | Export-Csv -Path (Join-Path $OutputPath 'Triggers.csv') -NoTypeInformation
}
catch {
    Write-Warning "Failed to read triggers: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# Findings + summary
# ---------------------------------------------------------------------------
$findings | Export-Csv -Path (Join-Path $OutputPath 'Findings.csv') -NoTypeInformation

Write-Section 'Summary'
Write-Host "Factory:      $DataFactoryName"
Write-Host "Findings:     $($findings.Count) total — $((@($findings | Where-Object Severity -eq 'Risk')).Count) Risk / $((@($findings | Where-Object Severity -eq 'Warning')).Count) Warning / $((@($findings | Where-Object Severity -eq 'Info')).Count) Info"
Write-Host "Output:       $OutputPath"
