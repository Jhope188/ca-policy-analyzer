#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Microsoft.Graph.Authentication'; ModuleVersion = '2.0.0' }
<#
.SYNOPSIS
    Exports Conditional Access data for offline analysis in CA Policy Analyzer.

.DESCRIPTION
    Reads Conditional Access policies and the data needed to analyze them from
    Microsoft Graph and writes a single JSON file that can be imported into
    CA Policy Analyzer (Import Offline Export).

    The script only reads. It makes GET requests plus one read-only POST
    (/directoryObjects/getByIds, which resolves object ids to names) and never
    changes anything in the tenant.

    It depends only on Microsoft.Graph.Authentication; every call goes through
    Invoke-MgGraphRequest. Works on Windows PowerShell 5.1 and PowerShell 7.

    Delegated scopes requested (all read-only):
      Policy.Read.All                 Authentication strength policies
      Policy.Read.ConditionalAccess   CA policies, named locations, CA settings
      Application.Read.All            Service principals
      Directory.Read.All              Users, groups and roles referenced by policies
      Organization.Read.All           Tenant name and subscribed SKUs (licenses)
      AuditLog.Read.All               Sign-in app summary (not requested with -SkipSignInLogs)

    Optional datasets (CA settings, sign-in apps, and others) that return
    403 Forbidden produce a warning and an empty value. If Conditional Access
    policies cannot be read, the script stops with an error.

.PARAMETER OutputPath
    Path of the JSON file to write. Defaults to .\ca-offline-export.json.

.PARAMETER SkipSignInLogs
    Skips the unregistered sign-in app summary. Use for tenants without
    Entra ID P1 or without AuditLog.Read.All consent. The analyzer then reports
    that check as unavailable.

.PARAMETER TenantId
    Tenant id or domain to sign in to. Defaults to the home tenant of the
    signed-in account.

.EXAMPLE
    .\ca-offline-export.ps1

.EXAMPLE
    .\ca-offline-export.ps1 -TenantId contoso.onmicrosoft.com -OutputPath C:\Temp\contoso-ca.json

.EXAMPLE
    .\ca-offline-export.ps1 -SkipSignInLogs
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Interactive progress for the person running the export; nothing here is pipeline output.')]
[CmdletBinding()]
param(
    [string]$OutputPath = '.\ca-offline-export.json',
    [switch]$SkipSignInLogs,
    [string]$TenantId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$v1 = 'https://graph.microsoft.com/v1.0'
$beta = 'https://graph.microsoft.com/beta'
$includeUnknownEnums = @{ Prefer = 'include-unknown-enum-members' }

function Invoke-GraphGet {
    param([string]$Uri, [hashtable]$Headers = @{})
    Invoke-MgGraphRequest -Method GET -Uri $Uri -Headers $Headers -OutputType Hashtable
}

# Returns every item of a collection, following @odata.nextLink.
function Get-GraphCollection {
    param([string]$Uri, [hashtable]$Headers = @{})
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $page = Invoke-GraphGet -Uri $Uri -Headers $Headers
        foreach ($item in @($page['value'])) { if ($null -ne $item) { $items.Add($item) } }
        $Uri = $page['@odata.nextLink']
    }
    , $items.ToArray()
}

function Test-Forbidden {
    param($ErrorRecord)
    $response = $ErrorRecord.Exception.PSObject.Properties['Response']
    if ($response -and $response.Value -and [int]$response.Value.StatusCode -eq 403) { return $true }
    return "$ErrorRecord" -match '\b403\b|Forbidden|Authorization_RequestDenied'
}

# Runs an optional dataset; 403 warns and returns $Fallback, any other error stops.
function Invoke-Optional {
    param([string]$Name, [scriptblock]$Action, $Fallback)
    try {
        & $Action
    } catch {
        if (-not (Test-Forbidden $_)) { throw }
        Write-Warning "$Name skipped (403 Forbidden: missing permission or license). $($_.Exception.Message)"
        if ($null -eq $Fallback) { return $null }
        , $Fallback
    }
}

function Write-Step { param([string]$Text) Write-Host "  - $Text" -ForegroundColor Cyan }
function Write-Done { param([string]$Text) Write-Host "      $Text" -ForegroundColor DarkGray }

# --- Sign in ---------------------------------------------------------------
$scopes = @(
    'Policy.Read.All'
    'Policy.Read.ConditionalAccess'
    'Application.Read.All'
    'Directory.Read.All'
    'Organization.Read.All'
)
if (-not $SkipSignInLogs) { $scopes += 'AuditLog.Read.All' }

Write-Host 'CA Policy Analyzer - offline export (read-only)' -ForegroundColor White
$connectParams = @{ Scopes = $scopes; NoWelcome = $true }
if ($TenantId) { $connectParams['TenantId'] = $TenantId }
Connect-MgGraph @connectParams
$context = Get-MgContext
if (-not $context) { throw 'Connect-MgGraph did not return a Graph context.' }
Write-Host "Connected as $($context.Account) to tenant $($context.TenantId)" -ForegroundColor White
$unavailable = [System.Collections.Generic.List[string]]::new()

# --- Tenant ------------------------------------------------------------------
Write-Step 'Tenant'
$organization = Invoke-Optional 'Tenant details' {
    Get-GraphCollection "$v1/organization?`$select=id,displayName"
} @()
$tenantIdValue = $context.TenantId
$tenantName = $null
if ($organization.Count -gt 0) {
    $tenantIdValue = $organization[0]['id']
    $tenantName = $organization[0]['displayName']
} else { $unavailable.Add('tenant name') }
Write-Done "$tenantName ($tenantIdValue)"

# --- Conditional Access policies (required) --------------------------------
Write-Step 'Conditional Access policies'
try {
    $policies = Get-GraphCollection "$beta/identity/conditionalAccess/policies" $includeUnknownEnums
} catch {
    throw "Could not read Conditional Access policies. The signed-in account needs Policy.Read.All and a role such as Security Reader or Conditional Access Administrator. $($_.Exception.Message)"
}
Write-Done "$($policies.Count) policies"

# --- Conditional Access settings (optional) --------------------------------
Write-Step 'Conditional Access settings'
$caSettings = Invoke-Optional 'Conditional Access settings' {
    $settings = Invoke-GraphGet "$beta/identity/conditionalAccess/settings"
    $settings.Remove('@odata.context')
    $settings
} $null
if ($null -eq $caSettings) { $unavailable.Add('CA settings') } else { Write-Done 'collected' }

# --- Named locations, service principals, auth strengths, SKUs ------------
Write-Step 'Named locations'
$namedLocations = Invoke-Optional 'Named locations' {
    Get-GraphCollection "$beta/identity/conditionalAccess/namedLocations"
} @()
Write-Done "$($namedLocations.Count) named locations"

Write-Step 'Service principals'
$spForbidden = $false
$servicePrincipals = Invoke-Optional 'Service principals' {
    Get-GraphCollection "$v1/servicePrincipals?`$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,tags&`$top=999"
} $null
if ($null -eq $servicePrincipals) { $spForbidden = $true; $servicePrincipals = @(); $unavailable.Add('service principals') }
Write-Done "$($servicePrincipals.Count) service principals"

Write-Step 'Authentication strength policies'
$authStrengthPolicies = Invoke-Optional 'Authentication strength policies' {
    Get-GraphCollection "$beta/policies/authenticationStrengthPolicies"
} @()
Write-Done "$($authStrengthPolicies.Count) authentication strengths"

Write-Step 'Subscribed SKUs'
$subscribedSkus = Invoke-Optional 'Subscribed SKUs' {
    Get-GraphCollection "$v1/subscribedSkus"
} @()
Write-Done "$($subscribedSkus.Count) SKUs"

# --- Directory objects referenced by policies ------------------------------
Write-Step 'Directory objects referenced by policies'
$guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
$objectIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$roleIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($policy in $policies) {
    $conditions = $policy['conditions']
    if (-not $conditions -or -not $conditions['users']) { continue }
    $users = $conditions['users']
    foreach ($key in 'includeUsers', 'excludeUsers', 'includeGroups', 'excludeGroups', 'includeRoles', 'excludeRoles') {
        foreach ($id in @($users[$key])) {
            if ($id -is [string] -and $id -match $guid) {
                [void]$objectIds.Add($id)
                if ($key -like '*Roles') { [void]$roleIds.Add($id) }
            }
        }
    }
}

$directoryObjects = [System.Collections.Generic.List[object]]::new()
$resolved = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
function Add-DirectoryObject {
    param($Object, [string]$DefaultType)
    if (-not $Object['id'] -or -not $resolved.Add($Object['id'])) { return }
    $type = $Object['@odata.type']
    if (-not $type) { $type = $DefaultType }
    $directoryObjects.Add([ordered]@{ id = $Object['id']; displayName = $Object['displayName']; '@odata.type' = $type })
}

$directoryForbidden = $false
$ids = @($objectIds)
for ($i = 0; $i -lt $ids.Count -and -not $directoryForbidden; $i += 1000) {
    $batch = $ids[$i..([Math]::Min($i + 999, $ids.Count - 1))]
    $result = Invoke-Optional 'Directory object names' {
        $body = @{ ids = @($batch) } | ConvertTo-Json -Depth 3
        Invoke-MgGraphRequest -Method POST -Uri "$v1/directoryObjects/getByIds" -Body $body -ContentType 'application/json' -OutputType Hashtable
    } $null
    if ($null -eq $result) { $directoryForbidden = $true; break }
    foreach ($obj in @($result['value'])) { if ($obj) { Add-DirectoryObject $obj 'unknown' } }
}

# Policies reference roles by template id; resolve any getByIds did not return.
$missingRoles = @($roleIds | Where-Object { -not $resolved.Contains($_) })
if ($missingRoles.Count -gt 0 -and -not $directoryForbidden) {
    $templates = Invoke-Optional 'Directory role templates' {
        Get-GraphCollection "$v1/directoryRoleTemplates?`$select=id,displayName"
    } @()
    foreach ($template in $templates) {
        if ($roleIds.Contains($template['id'])) { Add-DirectoryObject $template '#microsoft.graph.directoryRoleTemplate' }
    }
}
if ($directoryForbidden) { $unavailable.Add('directory object names') }
Write-Done "$($directoryObjects.Count) of $($objectIds.Count) referenced objects resolved"

# --- Apps that sign in without a service principal --------------------------
# Such an app cannot be selected in a CA policy, so it sits outside every policy.
# One row per app over the last 30 days, diffed against the service principals.
# $null (not an empty list) tells the analyzer the check was not run.
$signInApps = $null
$signInAppsTruncated = $false
if ($SkipSignInLogs) {
    Write-Step 'Sign-in app summary skipped (-SkipSignInLogs)'
    $unavailable.Add('sign-in apps')
} elseif ($spForbidden) {
    Write-Warning 'Sign-in app summary skipped: it needs the service principal list to tell registered apps apart.'
    $unavailable.Add('sign-in apps')
} else {
    Write-Step 'Sign-in app summary (last 30 days)'
    $appSummary = Invoke-Optional 'Sign-in app summary' {
        # Single request by design: the summary caps at 1000 rows (flagged as truncated).
        , @((Invoke-GraphGet "$beta/auditLogs/signInEventsAppSummary")['value'])
    } $null
    if ($null -eq $appSummary) {
        $unavailable.Add('sign-in apps')
    } else {
        $appSummary = @($appSummary | Where-Object { $null -ne $_ })
        $signInAppsTruncated = $appSummary.Count -ge 1000
        $spAppIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($sp in $servicePrincipals) { if ($sp['appId']) { [void]$spAppIds.Add($sp['appId']) } }
        $startIso = (Get-Date).ToUniversalTime().AddDays(-30).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $select = 'id,createdDateTime,userPrincipalName,ipAddress,appDisplayName,clientAppUsed,' +
            'resourceDisplayName,conditionalAccessStatus,appliedConditionalAccessPolicies'
        $unregistered = @($appSummary | Where-Object { $_['appId'] -and -not $spAppIds.Contains($_['appId']) })
        $list = [System.Collections.Generic.List[object]]::new()
        $n = 0
        foreach ($row in $unregistered) {
            $n++
            Write-Progress -Activity 'Sign-in evidence' -Status $row['appId'] -PercentComplete (100 * $n / $unregistered.Count)
            # /auditLogs/signIns returns interactive sign-ins unless another event type is
            # named, so probe all four; a service-principal-only app is invisible otherwise.
            $evidence = $null; $eventType = $null
            foreach ($mode in 'interactiveUser', 'nonInteractiveUser', 'servicePrincipal', 'managedIdentity') {
                $filter = "appId eq '$($row['appId'])' and createdDateTime ge $startIso"
                if ($mode -ne 'interactiveUser') { $filter += " and signInEventTypes/any(t: t eq '$mode')" }
                $uri = "$beta/auditLogs/signIns?`$filter=$([uri]::EscapeDataString($filter))&`$top=1&`$select=$select"
                try {
                    $hit = @((Invoke-GraphGet $uri $includeUnknownEnums)['value']) | Where-Object { $_ } | Select-Object -First 1
                    if ($hit) { $evidence = $hit; $eventType = $mode; break }
                } catch {
                    Write-Verbose "No $mode sign-in evidence for $($row['appId']): $($_.Exception.Message)"
                }
            }
            if (-not $evidence) { $evidence = @{} }
            $list.Add([ordered]@{
                    appId                            = $row['appId']
                    signInCount                      = $row['signInCount']
                    signInEventType                  = $eventType
                    displayName                      = $evidence['appDisplayName']
                    lastSeen                         = $evidence['createdDateTime']
                    requestId                        = $evidence['id']
                    userPrincipalName                = $evidence['userPrincipalName']
                    ipAddress                        = $evidence['ipAddress']
                    clientAppUsed                    = $evidence['clientAppUsed']
                    resourceDisplayName              = $evidence['resourceDisplayName']
                    conditionalAccessStatus          = $evidence['conditionalAccessStatus']
                    appliedConditionalAccessPolicies = $evidence['appliedConditionalAccessPolicies']
                })
        }
        Write-Progress -Activity 'Sign-in evidence' -Completed
        $signInApps = $list.ToArray()
        Write-Done "$($appSummary.Count) apps signed in, $($signInApps.Count) without a service principal$(if ($signInAppsTruncated) { ' (summary truncated at 1000)' })"
    }
}

# --- Write file -------------------------------------------------------------
$export = [ordered]@{
    tenantId                       = $tenantIdValue
    tenantDisplayName              = $tenantName
    conditionalAccessPolicies      = @($policies)
    conditionalAccessSettings      = $caSettings
    namedLocations                 = @($namedLocations)
    servicePrincipals              = @($servicePrincipals)
    directoryObjects               = $directoryObjects.ToArray()
    authenticationStrengthPolicies = @($authStrengthPolicies)
    subscribedSkus                 = @($subscribedSkus)
    signInApps                     = $signInApps
    signInAppsTruncated            = $signInAppsTruncated
}
$json = ConvertTo-Json -InputObject $export -Depth 30
# Windows PowerShell 5.1 writes dates as "\/Date(ms)\/"; rewrite them as ISO 8601.
$json = [regex]::Replace($json, '"\\/Date\((-?\d+)(?:[+-]\d{4})?\)\\/"', {
        param($m) '"' + [DateTimeOffset]::FromUnixTimeMilliseconds([long]$m.Groups[1].Value).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ') + '"'
    })
$fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
[System.IO.File]::WriteAllText($fullPath, $json, [System.Text.UTF8Encoding]::new($false))

Write-Host ''
Write-Host 'Export complete' -ForegroundColor Green
Write-Host "  Policies:               $($policies.Count)"
Write-Host "  Named locations:        $($namedLocations.Count)"
Write-Host "  Service principals:     $($servicePrincipals.Count)"
Write-Host "  Directory objects:      $($directoryObjects.Count)"
Write-Host "  Auth strengths:         $($authStrengthPolicies.Count)"
Write-Host "  Subscribed SKUs:        $($subscribedSkus.Count)"
Write-Host "  Unregistered sign-in apps: $(if ($null -eq $signInApps) { 'not collected' } else { $signInApps.Count })"
if ($unavailable.Count -gt 0) { Write-Host "  Not collected: $($unavailable -join ', ')" -ForegroundColor Yellow }
Write-Host "  File: $fullPath"
Write-Host 'Import this file in CA Policy Analyzer with Import Offline Export.'
