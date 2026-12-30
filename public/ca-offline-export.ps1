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

    Certificate authentication uses the equivalent Microsoft Graph application
    permissions from $ClientId and $Thumbprint. Admin consent and the private
    key must already be available. No delegated scopes are requested.

    Policy plans (preview), external authentication methods and per-policy
    sign-in matches are optional. External authentication methods also need a
    role such as Global Reader or Authentication Policy Administrator.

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
    Skips the unregistered sign-in app summary and the per-policy sign-in
    matches. Use for tenants without Entra ID P1 or without AuditLog.Read.All
    consent. The analyzer then reports those as unavailable.

.PARAMETER SignInScanMinutes
    Time limit for reading the last 14 days of sign-ins for per-policy matches.
    Default 15. A scan that hits the limit is reported as incomplete. Use 0 to
    skip it.

.PARAMETER PerformanceReport
    Records phase and Graph request timings, prints a performance summary and
    writes <OutputPath name>.performance.json beside the export. Off by default.
    The report lists Graph endpoints with IDs removed, plus any Graph error messages.

.PARAMETER TenantId
    Tenant id or domain. Can also be set as $TenantId before running the script.

.PARAMETER ClientId
    Application (client) ID for certificate authentication. Can also be set
    as $ClientId before running the script.

.PARAMETER Thumbprint
    Certificate thumbprint with a private key for certificate authentication.
    Can also be set as $Thumbprint before running the script.

.EXAMPLE
    .\ca-offline-export.ps1

.EXAMPLE
    .\ca-offline-export.ps1 -TenantId contoso.onmicrosoft.com -OutputPath C:\Temp\contoso-ca.json

.EXAMPLE
    .\ca-offline-export.ps1 -SkipSignInLogs

.EXAMPLE
    .\ca-offline-export.ps1 -PerformanceReport

.EXAMPLE
    $TenantId = '<tenant-id>'
    $ClientId = '<application-id>'
    $Thumbprint = '<certificate-thumbprint>'
    .\ca-offline-export.ps1
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Interactive progress for the person running the export; nothing here is pipeline output.')]
[CmdletBinding()]
param(
    [string]$OutputPath = '.\ca-offline-export.json',
    [switch]$SkipSignInLogs,
    [ValidateRange(0, 1440)]
    [int]$SignInScanMinutes = 15,
    [switch]$PerformanceReport,
    [string]$TenantId,
    [string]$ClientId,
    [string]$Thumbprint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Allow the three authentication values to be set in the caller's scope before
# running this file. Explicit parameters take precedence.
if (-not $PSBoundParameters.ContainsKey('TenantId')) {
    $callerValue = Get-Variable -Name TenantId -Scope 1 -ValueOnly -ErrorAction SilentlyContinue
    if (-not [string]::IsNullOrWhiteSpace([string]$callerValue)) { $TenantId = [string]$callerValue }
}
if (-not $PSBoundParameters.ContainsKey('ClientId')) {
    $callerValue = Get-Variable -Name ClientId -Scope 1 -ValueOnly -ErrorAction SilentlyContinue
    if (-not [string]::IsNullOrWhiteSpace([string]$callerValue)) { $ClientId = [string]$callerValue }
}
if (-not $PSBoundParameters.ContainsKey('Thumbprint')) {
    $callerValue = Get-Variable -Name Thumbprint -Scope 1 -ValueOnly -ErrorAction SilentlyContinue
    if (-not [string]::IsNullOrWhiteSpace([string]$callerValue)) { $Thumbprint = [string]$callerValue }
}
$Thumbprint = $Thumbprint -replace '\s', ''

$script:performanceEnabled = $PerformanceReport.IsPresent
$script:performanceRunTimer = [System.Diagnostics.Stopwatch]::StartNew()
$script:performanceRunStartedUtc = [datetime]::UtcNow
$script:performancePhases = [System.Collections.Generic.List[object]]::new()
$script:performanceRequests = [System.Collections.Generic.List[object]]::new()
$script:performanceBatchSubrequests = [System.Collections.Generic.List[object]]::new()
$script:performanceBatchFallbacks = [System.Collections.Generic.List[object]]::new()
$script:performancePhaseName = $null
$script:performancePhaseTimer = $null
$script:performancePhaseStartedUtc = $null

$v1 = 'https://graph.microsoft.com/v1.0'
$beta = 'https://graph.microsoft.com/beta'
$includeUnknownEnums = @{ Prefer = 'include-unknown-enum-members' }

function Complete-PerformancePhase {
    if (-not $script:performancePhaseTimer) { return }
    $script:performancePhaseTimer.Stop()
    $script:performancePhases.Add([pscustomobject][ordered]@{
            Name       = $script:performancePhaseName
            StartedUtc = $script:performancePhaseStartedUtc.ToString('o')
            DurationMs = [math]::Round($script:performancePhaseTimer.Elapsed.TotalMilliseconds, 3)
        })
    $script:performancePhaseName = $null
    $script:performancePhaseTimer = $null
    $script:performancePhaseStartedUtc = $null
}

function Get-SafeGraphEndpoint {
    param([Parameter(Mandatory)][string]$Uri)
    $endpoint = $Uri -replace '\?.*$', ''
    $endpoint = $endpoint -replace '(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', '<id>'
    $endpoint
}

function Get-GraphResultCount {
    param($Result)
    if ($null -eq $Result) { return 0 }
    if ($Result -is [System.Collections.IDictionary]) {
        if ($Result.Contains('value')) { return @($Result['value']).Count }
        if ($Result.Contains('responses')) { return @($Result['responses']).Count }
    }
    if ($Result -is [System.Array]) { return $Result.Count }
    1
}

function Invoke-TimedGraphRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST')][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [object]$Body,
        [string]$ContentType,
        [hashtable]$Headers = @{},
        [string]$OutputType,
        [int]$BatchSubrequestCount = 0,
        [int]$BatchAttempt = 0
    )

    $parameters = @{
        Method = $Method
        Uri = $Uri
        ErrorAction = 'Stop'
    }
    if ($PSBoundParameters.ContainsKey('Body')) { $parameters.Body = $Body }
    if ($ContentType) { $parameters.ContentType = $ContentType }
    if ($Headers.Count) { $parameters.Headers = $Headers }
    if ($OutputType) { $parameters.OutputType = $OutputType }
    if (-not $script:performanceEnabled) { return Invoke-MgGraphRequest @parameters }

    $startedUtc = [datetime]::UtcNow
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $result = Invoke-MgGraphRequest @parameters
        $timer.Stop()
        $script:performanceRequests.Add([pscustomobject][ordered]@{
                Sequence            = $script:performanceRequests.Count + 1
                Phase               = $script:performancePhaseName
                Method              = $Method
                Endpoint            = Get-SafeGraphEndpoint -Uri $Uri
                StartedUtc          = $startedUtc.ToString('o')
                DurationMs          = [math]::Round($timer.Elapsed.TotalMilliseconds, 3)
                ItemCount           = Get-GraphResultCount -Result $result
                BatchSubrequestCount = $BatchSubrequestCount
                BatchAttempt        = $BatchAttempt
                Succeeded           = $true
                ErrorType           = $null
                ErrorMessage        = $null
            })
        $result
    } catch {
        $timer.Stop()
        $script:performanceRequests.Add([pscustomobject][ordered]@{
                Sequence            = $script:performanceRequests.Count + 1
                Phase               = $script:performancePhaseName
                Method              = $Method
                Endpoint            = Get-SafeGraphEndpoint -Uri $Uri
                StartedUtc          = $startedUtc.ToString('o')
                DurationMs          = [math]::Round($timer.Elapsed.TotalMilliseconds, 3)
                ItemCount           = 0
                BatchSubrequestCount = $BatchSubrequestCount
                BatchAttempt        = $BatchAttempt
                Succeeded           = $false
                ErrorType           = $_.Exception.GetType().FullName
                ErrorMessage        = $_.Exception.Message
            })
        throw
    }
}

function Invoke-GraphGet {
    param([string]$Uri, [hashtable]$Headers = @{})
    Invoke-TimedGraphRequest -Method GET -Uri $Uri -Headers $Headers -OutputType Hashtable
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
            try {
                $response = Invoke-TimedGraphRequest -Method POST -Uri "$BaseUri/`$batch" -Body $body `
                    -ContentType 'application/json' -OutputType Hashtable `
                    -BatchSubrequestCount $pending.Count -BatchAttempt $attempt
            } catch {
                if ($_.Exception.Message -notmatch 'Invalid URI') { throw }
                Write-Warning "Graph rejected a batch URI; retrying its $($pending.Count) subrequest(s) individually."
                $fallbackIndex = 0
                foreach ($request in $pending) {
                    $fallbackIndex++
                    $method = [string]$request['method']
                    if ($method -ne 'GET') {
                        throw "Cannot safely retry rejected $method batch subrequest as an individual request."
                    }
                    $headers = if ($request['headers']) { $request['headers'] } else { @{} }
                    $individualUri = "$BaseUri$($request['url'])"
                    try {
                        $bodyResult = Invoke-TimedGraphRequest -Method GET `
                            -Uri $individualUri -Headers $headers -OutputType Hashtable
                    } catch {
                        throw "Individual fallback $fallbackIndex of $($pending.Count) failed: $($_.Exception.Message)"
                    }
                    $results[[string]$request['id']] = @{
                        id = [string]$request['id']
                        status = 200
                        headers = @{}
                        body = $bodyResult
                    }
                    if ($script:performanceEnabled) { $script:performanceBatchFallbacks.Add([pscustomobject][ordered]@{
                            Phase = $script:performancePhaseName
                            Method = $method
                            Endpoint = Get-SafeGraphEndpoint -Uri ([string]$request['url'])
                            Reason = 'Invalid URI from batch'
                        }) }
                }
                $pending = @()
                continue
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
                $willRetry = [int]$item['status'] -in @(429, 503, 504) -and $attempt -lt 3
                if ($script:performanceEnabled) { $script:performanceBatchSubrequests.Add([pscustomobject][ordered]@{
                        Sequence = $script:performanceBatchSubrequests.Count + 1
                        Phase = $script:performancePhaseName
                        Method = [string]$request[0]['method']
                        Endpoint = Get-SafeGraphEndpoint -Uri ([string]$request[0]['url'])
                        Attempt = $attempt
                        Status = [int]$item['status']
                        WillRetry = $willRetry
                    }) }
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
        $filter = [uri]::EscapeDataString("appId eq '$id'")
        $requests.Add(@{
            id = $id; method = 'GET'
            url = "/servicePrincipals?`$filter=$filter&`$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,tags&`$top=1"
        })
    }
    $responses = Invoke-GraphBatch $v1 $requests.ToArray()
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($id in $AppIds) {
        $response = $responses[$id]
        if ($response['status'] -eq 404) { continue }
        $found = @(
            if ($response['status'] -eq 200 -and $response['body'] -and
                    $response['body'].ContainsKey('value')) {
                $response['body']['value'] | Where-Object { $_['appId'] -eq $id }
            }
        )
        if ($response['status'] -ne 200 -or $found.Count -gt 1) {
            throw "Could not verify service principal for app $id (HTTP $($response['status']))."
        }
        if ($found.Count -eq 1) { $items.Add($found[0]) }
    }
    , $items.ToArray()
}

# Scans 14 days of sign-ins, newest week first, and keeps only the rows that can
# change a result: per-policy blocked/would-block samples and the newest Azure AD
# Graph audience evidence. The app attributes these rows exactly as it does live.
function Get-PolicySignInLog {
    param([string[]]$PolicyIds, [int]$Minutes)
    $format = 'yyyy-MM-ddTHH:mm:ss.fffZ'
    $now = [datetime]::UtcNow
    $start = $now.AddDays(-14).ToString($format)
    $middle = $now.AddDays(-7).ToString($format)
    $known = [System.Collections.Generic.HashSet[string]]::new([string[]]$PolicyIds, [System.StringComparer]::OrdinalIgnoreCase)
    $select = 'id,createdDateTime,userPrincipalName,ipAddress,location,clientAppUsed,' +
        'resourceDisplayName,appliedConditionalAccessPolicies'
    $rows = [System.Collections.Generic.List[object]]::new()
    $keptIds = [System.Collections.Generic.HashSet[string]]::new()
    $matchCount = @{}
    $audienceSeen = @{}
    $scanned = 0
    $missingCaData = 0
    $recentComplete = $false
    $truncated = $false
    $scanError = $null
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($window in @{ From = $middle; To = $now.ToString($format); Recent = $true },
            @{ From = $start; To = $middle; Recent = $false }) {
        $filter = [uri]::EscapeDataString("createdDateTime ge $($window.From) and createdDateTime le $($window.To)")
        $uri = "$beta/auditLogs/signIns?`$filter=$filter&`$select=$select&`$top=50"
        while ($uri) {
            if ($timer.Elapsed.TotalMinutes -ge $Minutes) {
                $truncated = $true
                $scanError = "Stopped after $Minutes minute(s). Re-run with a larger -SignInScanMinutes."
                break
            }
            try {
                $page = Invoke-GraphGet -Uri $uri -Headers $includeUnknownEnums
                if (-not $page.ContainsKey('value') -or $null -eq $page['value']) { throw 'Sign-in page omitted its value array.' }
            } catch {
                $truncated = $true
                $scanError = $_.Exception.Message
                Write-Warning "Per-policy sign-in scan stopped early: $scanError"
                break
            }
            foreach ($row in @($page['value'])) {
                if (-not $row) { continue }
                $scanned++
                $applied = $row['appliedConditionalAccessPolicies']
                if ($null -eq $applied) { $missingCaData++; continue }
                $isAudience = "$($row['resourceDisplayName'])".Trim() -eq 'Windows Azure Active Directory'
                $keep = [System.Collections.Generic.List[object]]::new()
                foreach ($policy in @($applied)) {
                    $id = [string]$policy['id']
                    if (-not $known.Contains($id)) { continue }
                    $result = [string]$policy['result']
                    $wanted = $false
                    if ($isAudience -and -not $audienceSeen.ContainsKey($id) -and
                            $result -in 'success', 'failure', 'reportOnlySuccess', 'reportOnlyFailure') {
                        $audienceSeen[$id] = $true
                        $wanted = $true
                    }
                    # One past the app's cap of 25 so it can report truncation.
                    if ($result -in 'failure', 'reportOnlyFailure' -and [int]$matchCount[$id] -lt 26) {
                        $matchCount[$id] = [int]$matchCount[$id] + 1
                        $wanted = $true
                    }
                    if ($wanted) { $keep.Add($policy) }
                }
                if ($keep.Count -and $keptIds.Add([string]$row['id'])) {
                    $row['appliedConditionalAccessPolicies'] = $keep.ToArray()
                    $rows.Add($row)
                }
            }
            $uri = $page['@odata.nextLink']
            Write-Progress -Activity 'Sign-in matches per policy' -Status "$scanned sign-ins scanned"
        }
        if ($truncated) { break }
        if ($window.Recent) { $recentComplete = $true }
    }
    Write-Progress -Activity 'Sign-in matches per policy' -Completed
    [ordered]@{
        windowStart = $start; scanTruncated = $truncated; recentWindowComplete = $recentComplete
        rowsScanned = $scanned; rowsMissingCaData = $missingCaData; scanError = $scanError
        rows = $rows.ToArray()
    }
}

function Write-Step {
    param([string]$Text)
    if ($script:performanceEnabled) {
        Complete-PerformancePhase
        $script:performancePhaseName = $Text
        $script:performancePhaseStartedUtc = [datetime]::UtcNow
        $script:performancePhaseTimer = [System.Diagnostics.Stopwatch]::StartNew()
    }
    Write-Host "  - $Text" -ForegroundColor Cyan
}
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
Write-Step 'Authentication'
$usesCertificateAuthentication = -not [string]::IsNullOrWhiteSpace($ClientId) -or
    -not [string]::IsNullOrWhiteSpace($Thumbprint)
if ($usesCertificateAuthentication -and (
        [string]::IsNullOrWhiteSpace($TenantId) -or
        [string]::IsNullOrWhiteSpace($ClientId) -or
        [string]::IsNullOrWhiteSpace($Thumbprint)
    )) {
    throw 'Certificate authentication requires TenantId, ClientId and Thumbprint. Set all three variables, or leave ClientId and Thumbprint empty for interactive authentication.'
}
$connectParams = @{ NoWelcome = $true; ContextScope = 'Process' }
if ($usesCertificateAuthentication) {
    $connectParams += @{
        ClientId = $ClientId
        TenantId = $TenantId
        CertificateThumbprint = $Thumbprint
    }
    Write-Done 'Certificate authentication'
} else {
    $connectParams.Scopes = $scopes
    if ($TenantId) { $connectParams.TenantId = $TenantId }
    Write-Done 'Delegated interactive authentication'
}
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
$namedLocations = Get-RequiredCollection 'named locations' "$beta/identity/conditionalAccess/namedLocations" $includeUnknownEnums `
    'The signed-in account needs Policy.Read.ConditionalAccess.'
Write-Done "$($namedLocations.Count) named locations"

# --- Conditional Access policy plans (preview, optional) --------------------
Write-Step 'Conditional Access policy plans'
$policyPlans = Invoke-Optional 'Policy plans' {
    $plans = Get-GraphCollection "$beta/identity/conditionalAccess/plans" $includeUnknownEnums
    foreach ($plan in $plans) {
        $plan['rules'] = Get-GraphCollection "$beta/identity/conditionalAccess/plans/$($plan['id'])/rules" $includeUnknownEnums
    }
    , $plans
} $null
if ($null -eq $policyPlans) { $unavailable.Add('policy plans') } else { Write-Done "$($policyPlans.Count) plans" }
# Shared and per-rule conditions of every plan.
$planConditions = @(
    foreach ($plan in @($policyPlans)) {
        if (-not $plan) { continue }
        $plan['sharedConditions']
        foreach ($rule in @($plan['rules'])) { if ($rule) { $rule['conditions'] } }
    }
) | Where-Object { $_ }

# --- External authentication methods (optional) -----------------------------
# Needs Global Reader or Authentication Policy Administrator. Only external
# provider entries are kept.
Write-Step 'External authentication methods'
$authMethodsPolicy = Invoke-Optional 'Authentication methods policy' {
    $response = Invoke-GraphGet "$v1/policies/authenticationMethodsPolicy"
    @{ authenticationMethodConfigurations = @(@($response['authenticationMethodConfigurations']) | Where-Object {
                $_ -and $_['@odata.type'] -eq '#microsoft.graph.externalAuthenticationMethodConfiguration'
            }) }
} $null
if ($null -eq $authMethodsPolicy) { $unavailable.Add('external authentication methods') }
else { Write-Done "$($authMethodsPolicy.authenticationMethodConfigurations.Count) external providers" }

$guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
$appSummary = $null
$signInAppsTruncated = $false
if ($SkipSignInLogs) {
    Write-Step 'Sign-in app summary skipped (-SkipSignInLogs)'
    $unavailable.Add('sign-in apps')
} else {
    Write-Step 'Sign-in app summary (last 30 days)'
    $appSummary = Invoke-Optional 'Sign-in app summary' {
        Get-GraphCollection "$beta/auditLogs/signInEventsAppSummary" $includeUnknownEnums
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
foreach ($conditions in $planConditions) {
    $apps = $conditions['applications']
    if (-not $apps) { continue }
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
    Get-GraphCollection "$beta/policies/authenticationStrengthPolicies" $includeUnknownEnums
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
foreach ($plan in @($policyPlans)) {
    if (-not $plan) { continue }
    foreach ($id in @($plan['owners'])) { if ($id -is [string] -and $id -match $guid) { [void]$objectIds.Add($id) } }
}
foreach ($conditions in $planConditions) {
    $users = $conditions['users']
    if (-not $users) { continue }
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

# A failed batch loses only its own names, as the app's per-object lookup does.
$namesIncomplete = $false
$ids = @($objectIds)
for ($i = 0; $i -lt $ids.Count; $i += 1000) {
    $batch = $ids[$i..([Math]::Min($i + 999, $ids.Count - 1))]
    $result = Invoke-Optional 'Directory object names' {
        $body = @{ ids = @($batch) } | ConvertTo-Json -Depth 3
        Invoke-TimedGraphRequest -Method POST -Uri "$v1/directoryObjects/getByIds" -Body $body -ContentType 'application/json' -OutputType Hashtable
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
    Write-Step 'Sign-in evidence enrichment'
    $unregistered = @($appSummary | Where-Object {
        $_['appId'] -is [string] -and $_['appId'] -match $guid -and
        $_['appId'] -ne '00000000-0000-0000-0000-000000000000' -and -not $principalByAppId.ContainsKey($_['appId'])
    } | Sort-Object { $_['signInCount'] } -Descending)
    $startIso = (Get-Date).ToUniversalTime().AddDays(-30).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $select = 'id,createdDateTime,userPrincipalName,ipAddress,appDisplayName,clientAppUsed,' +
        'resourceId,resourceDisplayName,status,conditionalAccessStatus,appliedConditionalAccessPolicies'
    $modes = @('interactiveUser', 'nonInteractiveUser', 'servicePrincipal', 'managedIdentity')
    $enrich = @($unregistered)
    $evidenceByApp = @{}
    $evidenceFailed = $false
    # /auditLogs/signIns is slow and throttles quickly, so query one event type at a
    # time and only ask the next type for apps that have no evidence yet.
    $remaining = @($enrich)
    foreach ($mode in $modes) {
        if ($remaining.Count -eq 0) { break }
        $requests = [System.Collections.Generic.List[object]]::new()
        foreach ($row in $remaining) {
            $filter = "appId eq '$($row['appId'])' and createdDateTime ge $startIso"
            if ($mode -ne 'interactiveUser') { $filter += " and signInEventTypes/any(t: t eq '$mode')" }
            $requests.Add(@{
                id = "$($row['appId']):$mode"; method = 'GET'
                url = "/auditLogs/signIns?`$filter=$([uri]::EscapeDataString($filter))&`$top=1&`$select=$select"
                headers = $includeUnknownEnums
            })
        }
        $evidenceResponses = Invoke-Optional "Sign-in evidence ($mode)" { Invoke-GraphBatch $beta $requests.ToArray() } $null
        if ($null -eq $evidenceResponses) { $evidenceFailed = $true; break }
        $next = [System.Collections.Generic.List[object]]::new()
        foreach ($row in $remaining) {
            $response = $evidenceResponses["$($row['appId']):$mode"]
            if (-not $response -or $response['status'] -ne 200 -or -not $response['body'] -or
                -not $response['body'].ContainsKey('value') -or $null -eq $response['body']['value']) {
                $evidenceFailed = $true
                $next.Add($row)
                continue
            }
            $hit = @($response['body']['value'] | Where-Object { $_ } | Select-Object -First 1)
            if ($hit.Count -gt 0) {
                $evidenceByApp[$row['appId']] = @{ event = $hit[0]; mode = $mode }
            } else {
                $next.Add($row)
            }
        }
        $remaining = $next.ToArray()
    }
    if ($evidenceFailed) {
        Write-Warning 'Some sign-in evidence requests failed; affected apps remain listed without complete evidence.'
        $unavailable.Add('some sign-in evidence')
    }

    Write-Step 'App registration name resolution'
    $requests = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $enrich) {
        $found = $evidenceByApp[$row['appId']]
        if (-not $found -or -not $found['event']['appDisplayName']) {
            $id = $row['appId']
            $filter = [uri]::EscapeDataString("appId eq '$id'")
            $requests.Add(@{
                id = $id; method = 'GET'
                url = "/applications?`$filter=$filter&`$select=appId,displayName&`$top=1"
            })
        }
    }
    $registrations = Invoke-Optional 'App registration names' { Invoke-GraphBatch $v1 $requests.ToArray() } $null
    if ($null -eq $registrations) { $registrations = @{}; $unavailable.Add('some app names') }
    Write-Step 'Assemble sign-in app results'
    $list = [System.Collections.Generic.List[object]]::new()
    $resourceIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($row in $unregistered) {
        $found = $evidenceByApp[$row['appId']]
        $evidence = if ($found) { $found['event'] } else { @{} }
        $eventType = if ($found) { $found['mode'] } else { $null }
        $appName = $evidence['appDisplayName']
        $registration = $registrations[$row['appId']]
        if (-not $appName -and $registration) {
            $appMatches = @(
                if ($registration['status'] -eq 200 -and $registration['body'] -and
                        $registration['body'].ContainsKey('value')) {
                    $registration['body']['value'] | Where-Object { $_['appId'] -eq $row['appId'] }
                }
            )
            if ($appMatches.Count -eq 1) {
                $appName = $appMatches[0]['displayName']
            } elseif ($registration['status'] -ne 200 -or $appMatches.Count -gt 1) {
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
        Write-Step 'Service principals for sign-in resources'
        foreach ($sp in (Get-TargetedServicePrincipals @($resourceIds))) { $principalByAppId[$sp['appId']] = $sp }
    }
    if ($unregistered.Count -gt 0) {
        # Name matching normalizes punctuation and whitespace, so exact-name Graph
        # filters would miss valid matches. Limit the inventory to tenant-owned apps.
        Write-Step 'Tenant-owned service principals for same-name matching'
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

# --- Sign-in matches per policy (optional, time boxed) -----------------------
$policySignInLog = $null
if (-not $SkipSignInLogs -and $SignInScanMinutes -gt 0) {
    Write-Step "Sign-in matches per policy (last 14 days, up to $SignInScanMinutes minutes)"
    $policySignInLog = Invoke-Optional 'Per-policy sign-in matches' {
        Get-PolicySignInLog -PolicyIds @($policies | ForEach-Object { $_['id'] } | Where-Object { $_ }) -Minutes $SignInScanMinutes
    } $null
}
if ($null -eq $policySignInLog) { $unavailable.Add('per-policy sign-in matches') }
else {
    Write-Done "$($policySignInLog.rowsScanned) sign-ins scanned$(if ($policySignInLog.scanTruncated) { ' (incomplete)' })"
}

# --- Write file -------------------------------------------------------------
Write-Step 'Serialize and write export'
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
if ($null -ne $policyPlans) { $export['policyPlans'] = @($policyPlans) }
if ($null -ne $authMethodsPolicy) { $export['authenticationMethodsPolicy'] = $authMethodsPolicy }
if ($null -ne $policySignInLog) { $export['policySignInLog'] = $policySignInLog }
$json = ConvertTo-Json -InputObject $export -Depth 30
$fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$outputDirectory = [System.IO.Path]::GetDirectoryName($fullPath)
if (-not (Test-Path -LiteralPath $outputDirectory)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
}
[System.IO.File]::WriteAllText($fullPath, $json, [System.Text.UTF8Encoding]::new($false))

if ($script:performanceEnabled) {
    Complete-PerformancePhase
    $script:performanceRunTimer.Stop()
    $phases = @($script:performancePhases)
    $requests = @($script:performanceRequests)
    $batchSubrequests = @($script:performanceBatchSubrequests)
    $batchFallbacks = @($script:performanceBatchFallbacks)
    $requestsByEndpoint = @(
        $requests |
            Group-Object -Property Method, Endpoint |
            ForEach-Object {
                [pscustomobject][ordered]@{
                    Method = $_.Group[0].Method
                    Endpoint = $_.Group[0].Endpoint
                    RequestCount = $_.Count
                    DurationMs = [math]::Round(($_.Group | Measure-Object -Property DurationMs -Sum).Sum, 3)
                    AverageMs = [math]::Round(($_.Group | Measure-Object -Property DurationMs -Average).Average, 3)
                    MaximumMs = [math]::Round(($_.Group | Measure-Object -Property DurationMs -Maximum).Maximum, 3)
                    FailedCount = @($_.Group | Where-Object { -not $_.Succeeded }).Count
                    BatchSubrequestCount = ($_.Group | Measure-Object -Property BatchSubrequestCount -Sum).Sum
                }
            } |
            Sort-Object -Property DurationMs -Descending
    )
    $batchSubrequestsByEndpoint = @(
        $batchSubrequests |
            Group-Object -Property Method, Endpoint |
            ForEach-Object {
                [pscustomobject][ordered]@{
                    Method = $_.Group[0].Method
                    Endpoint = $_.Group[0].Endpoint
                    AttemptCount = $_.Count
                    RetryCount = @($_.Group | Where-Object { $_.WillRetry }).Count
                    HttpErrorCount = @($_.Group | Where-Object { $_.Status -ge 400 -and $_.Status -ne 404 }).Count
                    NotFoundCount = @($_.Group | Where-Object { $_.Status -eq 404 }).Count
                    MaximumAttempts = ($_.Group | Measure-Object -Property Attempt -Maximum).Maximum
                }
            } |
            Sort-Object -Property AttemptCount -Descending
    )
    $performanceSummary = [ordered]@{
        ExporterVariant = 'targeted-service-principals-staged-batched-sign-in-evidence'
        Source = 'https://github.com/Jhope188/ca-policy-analyzer/blob/main/public/ca-offline-export.ps1'
        StartedUtc = $script:performanceRunStartedUtc.ToString('o')
        FinishedUtc = [datetime]::UtcNow.ToString('o')
        DurationMs = [math]::Round($script:performanceRunTimer.Elapsed.TotalMilliseconds, 3)
        RequestCount = $requests.Count
        FailedRequestCount = @($requests | Where-Object { -not $_.Succeeded }).Count
        BatchSubrequestAttemptCount = $batchSubrequests.Count
        BatchSubrequestRetryCount = @($batchSubrequests | Where-Object { $_.WillRetry }).Count
        IndividualBatchFallbackCount = $batchFallbacks.Count
        BatchSubrequestHttpErrorCount = @(
            $batchSubrequests | Where-Object { $_.Status -ge 400 -and $_.Status -ne 404 }
        ).Count
        Phases = $phases
        RequestsByEndpoint = $requestsByEndpoint
        BatchSubrequestsByEndpoint = $batchSubrequestsByEndpoint
        SlowestRequests = @(
            $requests |
                Sort-Object -Property DurationMs -Descending |
                Select-Object -First 20
        )
        Requests = $requests
        BatchSubrequests = $batchSubrequests
        BatchFallbacks = $batchFallbacks
    }
    $performancePath = [System.IO.Path]::Combine(
        $outputDirectory,
        "$([System.IO.Path]::GetFileNameWithoutExtension($fullPath)).performance.json"
    )
    $performanceSummary |
        ConvertTo-Json -Depth 10 |
        Set-Content -LiteralPath $performancePath -Encoding utf8
}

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
if ($script:performanceEnabled) {
    Write-Host ''
    Write-Host 'Performance' -ForegroundColor Cyan
    $phases |
        Sort-Object -Property DurationMs -Descending |
        Format-Table -AutoSize -Property Name, @{
            Name = 'Seconds'
            Expression = { [math]::Round($_.DurationMs / 1000, 3) }
        }
    Write-Host "  Total: $([math]::Round($script:performanceRunTimer.Elapsed.TotalSeconds, 3)) seconds"
    Write-Host "  Graph HTTP requests: $($requests.Count) ($(@($requests | Where-Object { -not $_.Succeeded }).Count) failed)"
    Write-Host "  Graph batch subrequests: $($batchSubrequests.Count) ($($performanceSummary.BatchSubrequestRetryCount) retries)"
    Write-Host "  Individual batch fallbacks: $($batchFallbacks.Count)"
    Write-Host "  Diagnostics: $performancePath"
}
Write-Host 'Import this file in CA Policy Analyzer: Or work offline > Upload export.'
