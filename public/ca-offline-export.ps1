#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Microsoft.Graph.Authentication'; ModuleVersion = '2.4.0' }
<#
.SYNOPSIS
    Exports Conditional Access data for offline analysis in CA Policy Analyzer.

.DESCRIPTION
    Reads Conditional Access policies and the data needed to analyze them from
    Microsoft Graph and writes a single JSON file that can be imported into
    CA Policy Analyzer (Or work offline > Upload export).

    The script only reads. It makes GET requests and read-only POST requests
    (/directoryObjects/getByIds and /$batch) and never changes the tenant.

    It depends only on Microsoft.Graph.Authentication; every call goes through
    Invoke-MgGraphRequest. Needs PowerShell 7 or later (Windows, macOS or Linux);
    #Requires stops Windows PowerShell 5.1 with a clear message.

    Delegated scopes requested (all read-only):
      Policy.Read.All                 Authentication strength policies
      Policy.Read.ConditionalAccess   CA policies, named locations, CA settings
      Application.Read.All            Service principals
      Directory.Read.All              Users, groups and roles referenced by policies
      RoleEligibilitySchedule.Read.Directory
                                      PIM-eligible admin roles (CIS admin checks)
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
        if (-not $page.ContainsKey('value') -or $null -eq $page['value']) {
            throw 'Graph collection response omitted its value array.'
        }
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

function Invoke-GraphBatch {
    param([string]$BaseUri, [object[]]$Requests)
    $results = @{}
    for ($offset = 0; $offset -lt $Requests.Count; $offset += 20) {
        $pending = @($Requests | Select-Object -Skip $offset -First 20)
        $attempt = 0
        while ($pending.Count -gt 0) {
            $attempt++
            $body = @{ requests = @($pending) } | ConvertTo-Json -Depth 10 -Compress
            $context = Get-MgRequestContext
            $previousTimeout = [int]$context.ClientTimeout.TotalSeconds
            $previousRetries = $context.MaxRetry
            try {
                Set-MgRequestContext -ClientTimeout 30 -MaxRetry 0 | Out-Null
                $response = Invoke-MgGraphRequest -Method POST -Uri "$BaseUri/`$batch" -Body $body `
                    -ContentType 'application/json' -OutputType Hashtable
            } finally {
                Set-MgRequestContext -ClientTimeout $previousTimeout -MaxRetry $previousRetries | Out-Null
            }
            if (-not $response.ContainsKey('responses')) { throw 'Graph batch response omitted responses.' }
            $retry = [System.Collections.Generic.List[object]]::new()
            $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $delay = 0
            foreach ($item in @($response['responses'])) {
                $request = @($pending | Where-Object { $_['id'] -eq $item['id'] })
                if ($request.Count -ne 1 -or -not $seen.Add([string]$item['id'])) {
                    throw 'Graph batch returned an unexpected or duplicate response ID.'
                }
                if ([int]$item['status'] -in @(429, 503, 504) -and $attempt -lt 3) {
                    $retry.Add($request[0])
                    $seconds = 1
                    if ($item['headers'] -and $item['headers']['Retry-After']) {
                        if (-not [int]::TryParse([string]$item['headers']['Retry-After'], [ref]$seconds)) {
                            throw 'Graph batch returned an invalid Retry-After value.'
                        }
                    }
                    if ($seconds -gt 30 -or $seconds -lt 0) { throw "Graph requested an unsupported retry delay: $seconds seconds." }
                    $delay = [Math]::Max($delay, $seconds)
                } else {
                    $results[[string]$item['id']] = $item
                }
            }
            if ($seen.Count -ne $pending.Count) { throw 'Graph batch omitted one or more responses.' }
            $pending = @($retry.ToArray())
            if ($pending.Count -gt 0) { Start-Sleep -Seconds $delay }
        }
    }
    return $results
}

function Get-TargetedServicePrincipals {
    param([string[]]$AppIds)
    $requests = [System.Collections.Generic.List[object]]::new()
    foreach ($id in $AppIds) {
        $requests.Add(@{
            id = $id; method = 'GET'
            url = "/servicePrincipals(appId='$id')?`$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,tags"
        })
    }
    $responses = Invoke-GraphBatch $v1 $requests.ToArray()
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($id in $AppIds) {
        $response = $responses[$id]
        if ($response['status'] -eq 404) { continue }
        if ($response['status'] -ne 200 -or -not $response['body'] -or $response['body']['appId'] -ne $id) {
            throw "Could not verify service principal for app $id (HTTP $($response['status']))."
        }
        $items.Add($response['body'])
    }
    , $items.ToArray()
}

function Write-Step { param([string]$Text) Write-Host "  - $Text" -ForegroundColor Cyan }
function Write-Done { param([string]$Text) Write-Host "      $Text" -ForegroundColor DarkGray }

# --- Sign in ---------------------------------------------------------------
$scopes = @(
    'Policy.Read.All'
    'Policy.Read.ConditionalAccess'
    'Application.Read.All'
    'Directory.Read.All'
    'RoleEligibilitySchedule.Read.Directory'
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

$guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
$appSummary = $null
$signInAppsTruncated = $false
if ($SkipSignInLogs) {
    Write-Step 'Sign-in app summary skipped (-SkipSignInLogs)'
    $unavailable.Add('sign-in apps')
} else {
    Write-Step 'Sign-in app summary (last 30 days)'
    $appSummary = Invoke-Optional 'Sign-in app summary' {
        $summary = Invoke-GraphGet "$beta/auditLogs/signInEventsAppSummary"
        if (-not $summary.ContainsKey('value') -or $null -eq $summary['value']) {
            throw 'Graph sign-in summary omitted its value array.'
        }
        , @($summary['value'])
    } $null
    if ($null -eq $appSummary) { $unavailable.Add('sign-in apps') }
    else {
        $appSummary = @($appSummary | Where-Object { $null -ne $_ })
        $signInAppsTruncated = $appSummary.Count -ge 1000
    }
}

Write-Step 'Service principals referenced by policies or sign-ins'
$appIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
[void]$appIds.Add('6aa00308-ea33-4caa-90d6-ae905d8cb51b')
foreach ($policy in $policies) {
    $conditions = $policy['conditions']
    if (-not $conditions -or -not $conditions['applications']) { continue }
    $apps = $conditions['applications']
    foreach ($id in @($apps['includeApplications']) + @($apps['excludeApplications'])) {
        if ($id -is [string] -and $id -match $guid) { [void]$appIds.Add($id) }
    }
}
foreach ($row in @($appSummary)) {
    if ($row -and $row['appId'] -is [string] -and $row['appId'] -match $guid -and
        $row['appId'] -ne '00000000-0000-0000-0000-000000000000') {
        [void]$appIds.Add($row['appId'])
    }
}
try {
    $targetedPrincipals = Get-TargetedServicePrincipals @($appIds)
} catch {
    throw "Could not read required service principals. The signed-in account needs Application.Read.All. $($_.Exception.Message)"
}
$principalByAppId = @{}
foreach ($sp in $targetedPrincipals) { $principalByAppId[$sp['appId']] = $sp }
Write-Done "$($principalByAppId.Count) referenced service principals"

Write-Step 'Authentication strength policies'
$authStrengthPolicies = Invoke-Optional 'Authentication strength policies' {
    Get-GraphCollection "$beta/policies/authenticationStrengthPolicies"
} @()
Write-Done "$($authStrengthPolicies.Count) authentication strengths"

Write-Step 'Admin role assignments'
$roleDefinitions = $null
$roleAssignments = $null
$roleEligibility = $null
try {
    $roleDefinitions = Get-GraphCollection "$v1/roleManagement/directory/roleDefinitions"
    $roleAssignments = Get-GraphCollection "$v1/roleManagement/directory/roleAssignments?`$expand=principal"
} catch {
    Write-Warning "Admin role assignments skipped: $($_.Exception.Message)"
}
try {
    $roleEligibility = Get-GraphCollection "$v1/roleManagement/directory/roleEligibilitySchedules?`$expand=principal"
} catch {
    # Without PIM licensing there are no eligible assignments to miss.
    if ("$($_.Exception.Message) $($_.ErrorDetails.Message)" -match 'AadPremiumLicenseRequired') {
        $roleEligibility = @()
    } else {
        Write-Warning "PIM-eligible role assignments skipped: $($_.Exception.Message)"
    }
}
Write-Done "$(@($roleAssignments).Count) active, $(@($roleEligibility).Count) eligible"

Write-Step 'Subscribed SKUs'
$subscribedSkus = Invoke-Optional 'Subscribed SKUs' {
    Get-GraphCollection "$v1/subscribedSkus"
} @()
Write-Done "$($subscribedSkus.Count) SKUs"

# --- Directory objects referenced by policies ------------------------------
Write-Step 'Directory objects referenced by policies'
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
# $null (not an empty list) tells the analyzer the check was not run.
$signInApps = $null
if ($null -ne $appSummary) {
    $unregistered = @($appSummary | Where-Object {
        $_['appId'] -is [string] -and $_['appId'] -match $guid -and
        $_['appId'] -ne '00000000-0000-0000-0000-000000000000' -and -not $principalByAppId.ContainsKey($_['appId'])
    } | Sort-Object { $_['signInCount'] } -Descending)
    $startIso = (Get-Date).ToUniversalTime().AddDays(-30).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $select = 'id,createdDateTime,userPrincipalName,ipAddress,appDisplayName,clientAppUsed,' +
        'resourceId,resourceDisplayName,status,conditionalAccessStatus,appliedConditionalAccessPolicies'
    $modes = @('interactiveUser', 'nonInteractiveUser', 'servicePrincipal', 'managedIdentity')
    $enrich = @($unregistered)
    $requests = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $enrich) {
        foreach ($mode in $modes) {
            $filter = "appId eq '$($row['appId'])' and createdDateTime ge $startIso"
            if ($mode -ne 'interactiveUser') { $filter += " and signInEventTypes/any(t: t eq '$mode')" }
            $requests.Add(@{
                id = "$($row['appId']):$mode"; method = 'GET'
                url = "/auditLogs/signIns?`$filter=$([uri]::EscapeDataString($filter))&`$top=1&`$select=$select"
                headers = $includeUnknownEnums
            })
        }
    }
    $evidenceResponses = Invoke-Optional 'Sign-in evidence' { Invoke-GraphBatch $beta $requests.ToArray() } $null
    if ($null -eq $evidenceResponses) { $evidenceResponses = @{}; $unavailable.Add('some sign-in evidence') }
    $evidenceByApp = @{}
    $evidenceFailed = $false
    foreach ($row in $enrich) {
        foreach ($mode in $modes) {
            $response = $evidenceResponses["$($row['appId']):$mode"]
            if (-not $response -or $response['status'] -ne 200 -or -not $response['body'] -or
                -not $response['body'].ContainsKey('value') -or $null -eq $response['body']['value']) {
                $evidenceFailed = $true
                continue
            }
            $hit = @($response['body']['value'] | Where-Object { $_ } | Select-Object -First 1)
            if ($hit.Count -gt 0) {
                $evidenceByApp[$row['appId']] = @{ event = $hit[0]; mode = $mode }
                break
            }
        }
    }
    if ($evidenceFailed) {
        Write-Warning 'Some sign-in evidence requests failed; affected apps remain listed without complete evidence.'
        $unavailable.Add('some sign-in evidence')
    }

    $requests = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $enrich) {
        $found = $evidenceByApp[$row['appId']]
        if (-not $found -or -not $found['event']['appDisplayName']) {
            $id = $row['appId']
            $requests.Add(@{ id = $id; method = 'GET'; url = "/applications(appId='$id')?`$select=appId,displayName" })
        }
    }
    $registrations = Invoke-Optional 'App registration names' { Invoke-GraphBatch $v1 $requests.ToArray() } $null
    if ($null -eq $registrations) { $registrations = @{}; $unavailable.Add('some app names') }
    $list = [System.Collections.Generic.List[object]]::new()
    $resourceIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($row in $unregistered) {
        $found = $evidenceByApp[$row['appId']]
        $evidence = if ($found) { $found['event'] } else { @{} }
        $eventType = if ($found) { $found['mode'] } else { $null }
        $appName = $evidence['appDisplayName']
        $registration = $registrations[$row['appId']]
        if (-not $appName -and $registration) {
            if ($registration['status'] -eq 200 -and $registration['body'] -and $registration['body']['appId'] -eq $row['appId']) {
                $appName = $registration['body']['displayName']
            } elseif ($registration['status'] -ne 404) {
                Write-Warning "App-name lookup failed or returned a different app ID for $($row['appId'])."
                $unavailable.Add('some app names')
            }
        }
        $resourceId = $evidence['resourceId']
        if ($resourceId -is [string] -and $resourceId -match $guid -and -not $principalByAppId.ContainsKey($resourceId)) {
            [void]$resourceIds.Add($resourceId)
        }
        $list.Add([ordered]@{
            appId = $row['appId']; signInCount = $row['signInCount']; signInEventType = $eventType
            displayName = $appName; lastSeen = $evidence['createdDateTime']; requestId = $evidence['id']
            userPrincipalName = $evidence['userPrincipalName']; ipAddress = $evidence['ipAddress']
            clientAppUsed = $evidence['clientAppUsed']; resourceId = $resourceId
            resourceDisplayName = $evidence['resourceDisplayName']; status = $evidence['status']
            conditionalAccessStatus = $evidence['conditionalAccessStatus']
            appliedConditionalAccessPolicies = $evidence['appliedConditionalAccessPolicies']
        })
    }
    if ($resourceIds.Count -gt 0) {
        foreach ($sp in (Get-TargetedServicePrincipals @($resourceIds))) { $principalByAppId[$sp['appId']] = $sp }
    }
    if ($unregistered.Count -gt 0) {
        # Name matching normalizes punctuation and whitespace, so exact-name Graph
        # filters would miss valid matches. Limit the inventory to tenant-owned apps.
        if ($tenantIdValue -notmatch $guid) { throw 'Cannot discover same-name service principals without a valid tenant ID.' }
        $filter = [uri]::EscapeDataString("appOwnerOrganizationId eq $tenantIdValue")
        $owned = Get-RequiredCollection 'tenant-owned service principals' `
            "$v1/servicePrincipals?`$filter=$filter&`$count=true&`$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,tags&`$top=999" `
            @{ ConsistencyLevel = 'eventual' } 'The signed-in account needs Application.Read.All.'
        foreach ($sp in $owned) {
            if ($sp['appId']) { $principalByAppId[$sp['appId']] = $sp }
        }
    }
    $signInApps = $list.ToArray()
    Write-Done "$($appSummary.Count) apps signed in, $($signInApps.Count) without a service principal$(if ($signInAppsTruncated) { ' (summary truncated at 1000)' })"
}
$servicePrincipals = @($principalByAppId.Values)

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
# A dataset that could not be read is omitted, not written as empty.
if ($null -ne $roleDefinitions) { $export['roleDefinitions'] = @($roleDefinitions) }
if ($null -ne $roleAssignments) { $export['roleAssignments'] = @($roleAssignments) }
if ($null -ne $roleEligibility) { $export['roleEligibilitySchedules'] = @($roleEligibility) }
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
