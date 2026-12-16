#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Microsoft.Graph.Authentication'; ModuleVersion = '2.4.0' }
<#
.SYNOPSIS
    Exports Conditional Access data for offline analysis in CA Policy Analyzer.

.DESCRIPTION
    Reads Conditional Access policies and the data needed to analyze them from
    Microsoft Graph and writes a single JSON file that can be imported into
    CA Policy Analyzer (Or work offline > Upload export).

    The script only reads. It makes GET requests plus one read-only POST
    (/directoryObjects/getByIds, which resolves object ids to names) and never
    changes anything in the tenant.

    It depends only on Microsoft.Graph.Authentication; every call goes through
    Invoke-MgGraphRequest. Needs PowerShell 7 or later (Windows, macOS or Linux);
    #Requires stops Windows PowerShell 5.1 with a clear message.

    Delegated scopes requested (all read-only):
      Policy.Read.All                 Authentication strength policies
      Policy.Read.ConditionalAccess   CA policies, named locations, CA settings
      Application.Read.All            Service principals
      Directory.Read.All              Users, groups and roles referenced by policies
      Organization.Read.All           Tenant name and subscribed SKUs (licenses)
      AuditLog.Read.All               Sign-in app summary (not requested with -SkipSignInLogs)

    Like the online analyzer, it stops with an error if Conditional Access
    policies, named locations or service principals cannot be read: an empty
    list there would read as "none" and produce false findings. If an optional
    dataset (CA settings, authentication strengths, SKUs, directory object
    names, sign-in apps) cannot be read, for example 403 without the permission
    or license, or 400/404 where a preview endpoint is not available, the
    script warns and leaves it out.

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

# Runs an optional dataset; any error warns and returns $Fallback, like the online
# analyzer, so one unavailable endpoint never costs the whole export.
function Invoke-Optional {
    param([string]$Name, [scriptblock]$Action, $Fallback)
    try {
        & $Action
    } catch {
        Write-Warning "$Name skipped: $($_.Exception.Message)"
        if ($null -eq $Fallback) { return $null }
        , $Fallback
    }
}

# Required datasets stop the export: an empty list would read as "none" and produce
# false findings, so these fail loudly, as in the online analyzer.
function Get-RequiredCollection {
    param([string]$Name, [string]$Uri, [hashtable]$Headers = @{}, [string]$Hint)
    try {
        Get-GraphCollection $Uri $Headers
    } catch {
        throw "Could not read $Name. $Hint $($_.Exception.Message)"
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
$policies = Get-RequiredCollection 'Conditional Access policies' "$beta/identity/conditionalAccess/policies" $includeUnknownEnums `
    'The signed-in account needs Policy.Read.All and a role such as Security Reader or Conditional Access Administrator.'
Write-Done "$($policies.Count) policies"

# --- Conditional Access settings (optional) --------------------------------
Write-Step 'Conditional Access settings'
$caSettings = Invoke-Optional 'Conditional Access settings' {
    $settings = Invoke-GraphGet "$beta/identity/conditionalAccess/settings"
    $settings.Remove('@odata.context')
    $settings
} $null
if ($null -eq $caSettings) { $unavailable.Add('CA settings') } else { Write-Done 'collected' }

# --- Named locations and service principals (required) --------------------
Write-Step 'Named locations'
$namedLocations = Get-RequiredCollection 'named locations' "$beta/identity/conditionalAccess/namedLocations" @{} `
    'The signed-in account needs Policy.Read.ConditionalAccess.'
Write-Done "$($namedLocations.Count) named locations"

Write-Step 'Service principals'
$servicePrincipals = Get-RequiredCollection 'service principals' `
    "$v1/servicePrincipals?`$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,tags&`$top=999" @{} `
    'The signed-in account needs Application.Read.All.'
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
$deviceCodeGroupIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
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
        $flows = $conditions['authenticationFlows']
        if ($policy['state'] -ne 'disabled' -and $flows -and $flows['transferMethods'] -and
            @($flows['transferMethods'] -split ',' | ForEach-Object { $_.Trim() }) -contains 'deviceCodeFlow') {
            foreach ($id in @($users['includeGroups']) + @($users['excludeGroups'])) {
                if ($id -is [string] -and $id -match $guid) { [void]$deviceCodeGroupIds.Add($id) }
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

# A failed batch loses only its own names, as the app's per-object lookup does.
$namesIncomplete = $false
$ids = @($objectIds)
for ($i = 0; $i -lt $ids.Count; $i += 1000) {
    $batch = $ids[$i..([Math]::Min($i + 999, $ids.Count - 1))]
    $result = Invoke-Optional 'Directory object names' {
        $body = @{ ids = @($batch) } | ConvertTo-Json -Depth 3
        Invoke-MgGraphRequest -Method POST -Uri "$v1/directoryObjects/getByIds" -Body $body -ContentType 'application/json' -OutputType Hashtable
    } $null
    if ($null -eq $result) { $namesIncomplete = $true; continue }
    foreach ($obj in @($result['value'])) { if ($obj) { Add-DirectoryObject $obj 'unknown' } }
}

# Policies reference roles by template id; resolve any getByIds did not return.
$missingRoles = @($roleIds | Where-Object { -not $resolved.Contains($_) })
if ($missingRoles.Count -gt 0) {
    $templates = Invoke-Optional 'Directory role templates' {
        Get-GraphCollection "$v1/directoryRoleTemplates?`$select=id,displayName"
    } @()
    foreach ($template in $templates) {
        if ($roleIds.Contains($template['id'])) { Add-DirectoryObject $template '#microsoft.graph.directoryRoleTemplate' }
    }
}
if ($namesIncomplete) { $unavailable.Add('some directory object names') }
foreach ($id in $deviceCodeGroupIds) {
    $group = Invoke-Optional "Device-code group metadata ($id)" {
        Invoke-GraphGet "$v1/groups/$id`?`$select=id,displayName,groupTypes,membershipRule,membershipRuleProcessingState"
    } $null
    if ($null -eq $group) {
        $unavailable.Add('some device-code group metadata')
        continue
    }
    Add-DirectoryObject $group '#microsoft.graph.group'
    $entry = $directoryObjects | Where-Object { $_['id'] -eq $id } | Select-Object -First 1
    $entry['groupTypes'] = $group['groupTypes']
    $entry['membershipRule'] = $group['membershipRule']
    $entry['membershipRuleProcessingState'] = $group['membershipRuleProcessingState']
}
Write-Done "$($directoryObjects.Count) of $($objectIds.Count) referenced objects resolved"

# --- Apps that sign in without a service principal --------------------------
# A missing client principal does not prove CA bypass; CA evaluates requested resources.
# One row per app over the last 30 days, diffed against the service principals.
# $null (not an empty list) tells the analyzer the check was not run.
$signInApps = $null
$signInAppsTruncated = $false
if ($SkipSignInLogs) {
    Write-Step 'Sign-in app summary skipped (-SkipSignInLogs)'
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
            'resourceId,resourceDisplayName,status,conditionalAccessStatus,appliedConditionalAccessPolicies'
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
            $appName = $evidence['appDisplayName']
            if (-not $appName) {
                $appFilter = [uri]::EscapeDataString("appId eq '$($row['appId'])'")
                $registration = Invoke-Optional "App name for $($row['appId'])" {
                    @((Invoke-GraphGet "$v1/applications?`$filter=$appFilter&`$select=appId,displayName&`$top=1")['value']) |
                        Where-Object { $_ } | Select-Object -First 1
                } $null
                if ($registration -and $registration['appId'] -eq $row['appId']) {
                    $appName = $registration['displayName']
                } elseif ($registration) {
                    Write-Warning "App-name lookup returned a different app ID for $($row['appId']); leaving the name unresolved."
                }
            }
            $list.Add([ordered]@{
                    appId                            = $row['appId']
                    signInCount                      = $row['signInCount']
                    signInEventType                  = $eventType
                    displayName                      = $appName
                    lastSeen                         = $evidence['createdDateTime']
                    requestId                        = $evidence['id']
                    userPrincipalName                = $evidence['userPrincipalName']
                    ipAddress                        = $evidence['ipAddress']
                    clientAppUsed                    = $evidence['clientAppUsed']
                    resourceId                       = $evidence['resourceId']
                    resourceDisplayName              = $evidence['resourceDisplayName']
                    status                           = $evidence['status']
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
Write-Host 'Import this file in CA Policy Analyzer: Or work offline > Upload export.'
