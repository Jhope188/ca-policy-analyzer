#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Microsoft.Graph.Authentication'; ModuleVersion = '2.4.0' }

$ErrorActionPreference = 'Stop'
$global:tenant = '11111111-1111-1111-1111-111111111111'
$global:registered = '22222222-2222-2222-2222-222222222222'
$global:missing = '33333333-3333-3333-3333-333333333333'
$global:resource = '44444444-4444-4444-4444-444444444444'
$global:owned = '55555555-5555-5555-5555-555555555555'
$global:throttled = $false
$global:failPrincipal = $false
$global:omitResponse = $false
$global:summaryMode = 'normal'
$global:seenBatches = [System.Collections.Generic.List[object]]::new()

function global:Connect-MgGraph { param($Scopes, $NoWelcome, $TenantId) }
function global:Get-MgContext { @{ Account = 'test'; TenantId = $global:tenant } }
function global:Start-Sleep { param($Seconds) }
function global:Invoke-MgGraphRequest {
    param($Method, $Uri, $Headers, $OutputType, $Body, $ContentType)
    if ($Uri -like '*/$batch') {
        $context = Get-MgRequestContext
        if ($context.ClientTimeout.TotalSeconds -ne 30 -or $context.MaxRetry -ne 0) {
            throw 'Graph batch request was not bounded.'
        }
        $requests = @((ConvertFrom-Json -InputObject $Body -AsHashtable)['requests'])
        if ($requests.Count -gt 20) { throw 'Batch exceeded Graph limit.' }
        $global:seenBatches.Add($requests)
        $responses = foreach ($request in $requests) {
            $id = $request['id']
            if ($request['url'] -like '/servicePrincipals*') {
                if ($global:failPrincipal) { @{ id = $id; status = 403; body = @{} }; continue }
                if ($id -eq $global:registered -and -not $global:throttled) {
                    $global:throttled = $true
                    @{ id = $id; status = 429; headers = @{ 'Retry-After' = '1' }; body = @{} }
                } elseif ($id -in @($global:registered, $global:resource)) {
                    @{ id = $id; status = 200; body = @{
                        id = "object-$id"; appId = $id; displayName = 'Registered'
                        appOwnerOrganizationId = 'external'; servicePrincipalType = 'Application'; tags = @()
                    } }
                } else { @{ id = $id; status = 404; body = @{} } }
            } elseif ($request['url'] -like '/auditLogs/signIns*') {
                if ($id -eq "$($global:missing):servicePrincipal") {
                    @{ id = $id; status = 200; body = @{ value = @(@{
                        id = 'event-1'; appDisplayName = 'Example-App'; createdDateTime = '2026-12-01T00:00:00Z'
                        resourceId = $global:resource; conditionalAccessStatus = 'failure'
                        status = @{ errorCode = 53003 }
                        appliedConditionalAccessPolicies = @(@{ id = 'policy'; result = 'failure' })
                    }) } }
                } else { @{ id = $id; status = 200; body = @{ value = @() } } }
            } elseif ($request['url'] -like '/applications*') {
                @{ id = $id; status = 404; body = @{} }
            } else { throw "Unexpected batch URL: $($request['url'])" }
        }
        if ($global:omitResponse) { return @{ responses = @() } }
        return @{ responses = @($responses) }
    }
    if ($Uri -like '*/organization*') { return @{ value = @(@{ id = $global:tenant; displayName = 'Test' }) } }
    if ($Uri -like '*/identity/conditionalAccess/policies') {
        return @{ value = @(@{
            state = 'enabled'
            conditions = @{
                applications = @{ includeApplications = @('All'); excludeApplications = @($global:registered) }
                users = @{}
            }
        }) }
    }
    if ($Uri -like '*/identity/conditionalAccess/settings') { return @{} }
    if ($Uri -like '*/identity/conditionalAccess/namedLocations') { return @{ value = @() } }
    if ($Uri -like '*/auditLogs/signInEventsAppSummary') {
        if ($global:summaryMode -eq 'empty') { return @{ value = @() } }
        if ($global:summaryMode -eq 'large') {
            $rows = for ($i = 1; $i -le 61; $i++) {
                @{ appId = ('aaaaaaaa-aaaa-aaaa-aaaa-{0:x12}' -f $i); signInCount = $i }
            }
            return @{ value = @($rows) }
        }
        return @{ value = @(@{ appId = $global:registered; signInCount = 20 }, @{ appId = $global:missing; signInCount = 10 }) }
    }
    if ($Uri -like '*/servicePrincipals?*') {
        if (($Uri -notmatch 'appOwnerOrganizationId' -and $Uri -notmatch 'page=2') -or
            $Headers['ConsistencyLevel'] -ne 'eventual') {
            throw 'Unexpected full service-principal inventory.'
        }
        if ($Uri -notmatch 'page=2') {
            return @{ value = @(); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/servicePrincipals?page=2' }
        }
        return @{ value = @(@{
            id = 'owned-object'; appId = $global:owned; displayName = 'Example_App'
            appOwnerOrganizationId = $global:tenant; servicePrincipalType = 'Application'; tags = @()
        }) }
    }
    if ($Uri -like '*/roleManagement/directory/*') { return @{ value = @() } }
    if ($Uri -like '*/policies/authenticationStrengthPolicies' -or $Uri -like '*/subscribedSkus') {
        return @{ value = @() }
    }
    throw "Unexpected Graph request: $Uri"
}

$exporter = Join-Path $PSScriptRoot '../public/ca-offline-export.ps1'
$output = Join-Path ([System.IO.Path]::GetTempPath()) "ca-offline-export-check-$PID.json"
$originalContext = Get-MgRequestContext
$originalTimeout = $originalContext.ClientTimeout
$originalRetries = $originalContext.MaxRetry
try {
    & $exporter -OutputPath $output
    $currentContext = Get-MgRequestContext
    if ($currentContext.ClientTimeout -ne $originalTimeout -or $currentContext.MaxRetry -ne $originalRetries) {
        throw 'Graph request settings were not restored.'
    }
    $result = Get-Content -Raw $output | ConvertFrom-Json -AsHashtable
    if (@($result['signInApps']).Count -ne 1 -or $result['signInApps'][0]['appId'] -ne $global:missing) {
        throw 'Registered and unregistered app classification is incorrect.'
    }
    $app = $result['signInApps'][0]
    if ($app['signInEventType'] -ne 'servicePrincipal' -or $app['requestId'] -ne 'event-1' -or
        $app['status']['errorCode'] -ne 53003 -or $app['appliedConditionalAccessPolicies'][0]['id'] -ne 'policy') {
        throw 'Detailed sign-in evidence was not preserved.'
    }
    foreach ($id in @($global:registered, $global:resource, $global:owned)) {
        if (@($result['servicePrincipals'] | Where-Object { $_['appId'] -eq $id }).Count -ne 1) {
            throw "Required service principal $id is missing."
        }
    }
    if (-not $global:throttled -or $global:seenBatches.Count -lt 3) { throw 'Batch retry or lookup was not exercised.' }
    $global:seenBatches.Clear()
    $global:summaryMode = 'large'
    & $exporter -OutputPath $output
    $result = Get-Content -Raw $output | ConvertFrom-Json -AsHashtable
    if (@($result['signInApps']).Count -ne 61) { throw 'The scan must retain every unregistered app.' }
    $evidenceRequests = @($global:seenBatches | ForEach-Object { $_ } | Where-Object { $_['url'] -like '/auditLogs/signIns*' })
    if ($evidenceRequests.Count -ne 244) { throw "Expected evidence requests for all 61 apps, got $($evidenceRequests.Count)." }
    $global:summaryMode = 'empty'
    & $exporter -OutputPath $output
    $result = Get-Content -Raw $output | ConvertFrom-Json -AsHashtable
    if ($null -eq $result['signInApps'] -or @($result['signInApps']).Count -ne 0) {
        throw 'A completed empty scan must remain distinguishable from an unavailable scan.'
    }
    & $exporter -OutputPath $output -SkipSignInLogs
    $result = Get-Content -Raw $output | ConvertFrom-Json -AsHashtable
    if ($null -ne $result['signInApps']) { throw 'A skipped scan must remain unavailable.' }
    $global:failPrincipal = $true
    try {
        & $exporter -OutputPath $output -SkipSignInLogs
        throw 'A failed required principal lookup should stop the export.'
    } catch {
        if ($_.Exception.Message -notmatch 'Could not read required service principals') { throw }
    }
    $global:failPrincipal = $false
    $global:omitResponse = $true
    try {
        & $exporter -OutputPath $output -SkipSignInLogs
        throw 'An incomplete batch should stop the export.'
    } catch {
        if ($_.Exception.Message -notmatch 'omitted one or more responses') { throw }
    }
    Write-Host 'Offline export targeted collection checks passed.'
} finally {
    if (Test-Path $output) { Remove-Item $output }
}
