# =============================================================================
# SCRIPT: New-ATGGdapRelationshipGUI.ps1
# AUTHOR: Ben Conant
# DATE:   June 26, 2026
#
# DESCRIPTION:
#   Generates a GDAP relationship request link for clients using least 
#   privilege roles to support Auto-Extend. Features a dynamic selection
#   checklist to allow granular control over requested permissions, and 
#   includes an unauthenticated domain-to-Tenant-ID lookup feature.
#   Handles its own MS Graph authentication session. Includes a management
#   pane to poll, terminate, and assign security groups to relationships.
# 
#
# VERSION HISTORY:
#   1.0 - Initial GUI build for Partner Center GDAP link generation
#   1.1 - Added Intune, Privileged Auth, Security, Cloud Device, and Directory Reader roles
#   1.2 - Implemented CheckedListBox for dynamic role selection and exclusion
#   1.3 - Integrated automated Domain to Tenant ID lookup via openid-configuration
#   1.4 - Replaced placeholder with functional MS Graph API logic and added browser auto-launch
#   1.5 - Added native Connect-MgGraph button for independent tool authentication
#   1.6 - Corrected ISO 8601 duration string formatting for Graph API payload
#   1.7 - Corrected invalid Entra Role Template GUID for Privileged Auth Administrator
#   1.8 - Corrected invalid Entra Role Template GUID for SharePoint Administrator
#   1.9 - Audited and corrected Entra Role Template GUIDs for Intune and Security Administrators
#   1.10- Fixed API logic to execute 'lockForApproval' request and updated URL to modern GDAP format
#   1.11- Added dynamic timestamp to displayName to prevent HTTP 409 Conflict errors
#   1.12- Expanded UI and added MS Graph GET/POST logic to poll and terminate existing relationships
#   1.13- Corrected URL variable mapping to use Relationship ID instead of Request ID
#   1.14- Corrected API logic to submit a termination request rather than calling a non-existent endpoint
#   1.15- Added lifecycle safety checks to prevent termination attempts on approvalPending relationships
#   1.16- Added Access Assignment logic to bind active GDAP roles to Partner Security Groups for AOBO
#   1.17- Added dynamic Group Name resolution so users can type "AdminAgents" instead of an Object ID
#   1.18- Reorganized right-pane UI to group List controls and separate assignment logic
#   1.19- Updated UI label for HelpdeskAgents and added 1-click Auto-Assign button for standard agent groups
#   1.20- Added On-Launch Async Module Version Checker and dynamic Update/Install Graph button logic
#   1.21- Added Top Banner for User Context display and Disconnect action
#   1.22- Replaced invalid -ForceRefresh with programmatic Disconnect-MgGraph to enforce fresh MFA claims
#   1.23- Added global error handlers to intercept 'unauthorizedMissingMfaTokenClaim' SSO/WAM traps
#   1.24- Removed -AcceptLicense from Update-Module to support older PowerShellGet environments
#   1.25- Upgraded Polling logic to fetch accessAssignments and dynamically resolve Group display names
#   1.26- Removed Auto-Launch feature to prevent session conflicts; upgraded output to RichTextBox for Click-to-Copy
#   1.27- Elevated scopes to Directory.Read.All for privileged group resolution; fixed RichTextBox COMException
# =============================================================================

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# --- Theming Variables ---
$colorBack = [System.Drawing.Color]::FromArgb(243, 243, 243)
$colorInputBack = [System.Drawing.Color]::White
$colorText = [System.Drawing.Color]::FromArgb(30, 30, 30)
$colorAccent = [System.Drawing.Color]::FromArgb(0, 120, 212)
$colorAccentText = [System.Drawing.Color]::White
$colorButtonGray = [System.Drawing.Color]::FromArgb(225, 225, 225)
$colorDestruct = [System.Drawing.Color]::FromArgb(209, 52, 56)
$defaultFont = New-Object System.Drawing.Font("Segoe UI", 9)
$largeFont = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
$titleFont = New-Object System.Drawing.Font("Segoe UI", 16, [System.Drawing.FontStyle]::Bold)

# --- Role Data Map ---
# Maps human-readable roles to their specific Entra ID GUIDs
$rolesMap = [ordered]@{
    "Exchange Administrator"        = "29232cdf-9323-42fd-ade2-1d097af3e4de"
    "SharePoint Administrator"      = "f28a1f50-f6e7-4571-818b-6a12f2af6b6c" 
    "Teams Administrator"           = "69091246-20e8-4a56-aa4d-066075b2a7a8"
    "User Administrator"            = "fe930be7-5e62-47db-91af-98c3a49a38b1"
    "License Administrator"         = "4d6ac14f-3453-41d0-bef9-a3e0c569773a"
    "Service Support Administrator" = "f023fd81-a637-4b56-95fd-791ac0226033"
    "Intune Administrator"          = "3a2c62db-5318-420d-8d74-23affee5d9d5" 
    "Privileged Auth Administrator" = "7be44c8a-adaf-4e2a-84d6-ab2649e08a13" 
    "Security Administrator"        = "194ae4cb-b126-40b2-bd5b-6091b380977d" 
    "Cloud Device Administrator"    = "7698a772-787b-4ac8-901f-60d6b08affd2"
    "Directory Readers"             = "88d8e3e3-8f55-4a1e-953a-9b9898b8876b"
}

# --- Main Form ---
$form = New-Object System.Windows.Forms.Form
$form.Text = "ATG GDAP Relationship Manager"
$form.Size = New-Object System.Drawing.Size(1000, 750)
$form.BackColor = $colorBack
$form.StartPosition = 'CenterScreen'

# =============================================================================
# TOP PANE: AUTHENTICATION BANNER
# =============================================================================

$pnlBanner = New-Object System.Windows.Forms.Panel
$pnlBanner.Size = New-Object System.Drawing.Size(1000, 40)
$pnlBanner.Location = New-Object System.Drawing.Point(0, 0)
$pnlBanner.BackColor = $colorAccent
$form.Controls.Add($pnlBanner)

$lblUserContext = New-Object System.Windows.Forms.Label
$lblUserContext.Text = "Not Connected to Microsoft Graph"
$lblUserContext.Font = $largeFont
$lblUserContext.ForeColor = $colorAccentText
$lblUserContext.AutoSize = $true
$lblUserContext.Location = New-Object System.Drawing.Point(20, 10)
$pnlBanner.Controls.Add($lblUserContext)

$btnLogout = New-Object System.Windows.Forms.Button
$btnLogout.Text = "Logout"
$btnLogout.Font = $defaultFont
$btnLogout.BackColor = $colorButtonGray
$btnLogout.ForeColor = $colorText
$btnLogout.Size = New-Object System.Drawing.Size(100, 26)
$btnLogout.Location = New-Object System.Drawing.Point(860, 7)
$btnLogout.Add_Click({
    try {
        Disconnect-MgGraph -ErrorAction SilentlyContinue
        $lblUserContext.Text = "Not Connected to Microsoft Graph"
        $txtOutput.Text = "Successfully disconnected and cleared token cache."
        $form.Update()
    } catch {
        $txtOutput.Text = "Error during disconnect: $_"
    }
})
$pnlBanner.Controls.Add($btnLogout)

# =============================================================================
# LEFT PANE: GENERATION
# =============================================================================

# Header
$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = "Generate GDAP Request"
$lblTitle.Font = $titleFont
$lblTitle.ForeColor = $colorText
$lblTitle.AutoSize = $true
$lblTitle.Location = New-Object System.Drawing.Point(20, 60)
$form.Controls.Add($lblTitle)

# Domain Input Label
$lblDomain = New-Object System.Windows.Forms.Label
$lblDomain.Text = "Customer Domain (e.g., client.com):"
$lblDomain.Font = $defaultFont
$lblDomain.ForeColor = $colorText
$lblDomain.AutoSize = $true
$lblDomain.Location = New-Object System.Drawing.Point(20, 110)
$form.Controls.Add($lblDomain)

# Domain Input Box
$txtDomain = New-Object System.Windows.Forms.TextBox
$txtDomain.BackColor = $colorInputBack
$txtDomain.ForeColor = $colorText
$txtDomain.Font = $defaultFont
$txtDomain.Size = New-Object System.Drawing.Size(310, 25)
$txtDomain.Location = New-Object System.Drawing.Point(20, 135)
$form.Controls.Add($txtDomain)

# Lookup Button (Neutral)
$btnLookup = New-Object System.Windows.Forms.Button
$btnLookup.Text = "Lookup ID"
$btnLookup.Font = $defaultFont
$btnLookup.BackColor = $colorButtonGray
$btnLookup.ForeColor = $colorText
$btnLookup.Size = New-Object System.Drawing.Size(100, 25)
$btnLookup.Location = New-Object System.Drawing.Point(340, 134)
$btnLookup.Add_Click({
    $domainName = $txtDomain.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($domainName)) {
        $txtOutput.Text = "Please enter a domain name to lookup."
        return
    }

    $txtOutput.Text = "Querying Microsoft for Tenant ID..."
    $form.Update()

    try {
        $Uri = "https://login.microsoftonline.com/$domainName/.well-known/openid-configuration"
        $OpenIdConfig = Invoke-RestMethod -Uri $Uri -ErrorAction Stop
        
        # The tenant ID is embedded in the token endpoint URL
        $TenantId = $OpenIdConfig.token_endpoint.Split('/')[3]
        
        $txtTenantId.Text = $TenantId
        $txtOutput.Text = "Successfully resolved Tenant ID for $domainName."
    }
    catch {
        $txtOutput.Text = "Error: Could not resolve Tenant ID. Verify the domain is spelled correctly and attached to an active M365 tenant."
    }
})
$form.Controls.Add($btnLookup)

# Tenant ID Input Label
$lblTenant = New-Object System.Windows.Forms.Label
$lblTenant.Text = "Customer Tenant ID:"
$lblTenant.Font = $defaultFont
$lblTenant.ForeColor = $colorText
$lblTenant.AutoSize = $true
$lblTenant.Location = New-Object System.Drawing.Point(20, 170)
$form.Controls.Add($lblTenant)

# Tenant ID Input Box
$txtTenantId = New-Object System.Windows.Forms.TextBox
$txtTenantId.BackColor = $colorInputBack
$txtTenantId.ForeColor = $colorText
$txtTenantId.Font = $defaultFont
$txtTenantId.Size = New-Object System.Drawing.Size(420, 25)
$txtTenantId.Location = New-Object System.Drawing.Point(20, 195)
$form.Controls.Add($txtTenantId)

# Roles Selection Label
$lblRoles = New-Object System.Windows.Forms.Label
$lblRoles.Text = "Select Roles to Include:"
$lblRoles.Font = $defaultFont
$lblRoles.ForeColor = $colorText
$lblRoles.AutoSize = $true
$lblRoles.Location = New-Object System.Drawing.Point(20, 230)
$form.Controls.Add($lblRoles)

# Roles CheckedListBox
$clbRoles = New-Object System.Windows.Forms.CheckedListBox
$clbRoles.BackColor = $colorInputBack
$clbRoles.ForeColor = $colorText
$clbRoles.Font = $defaultFont
$clbRoles.Size = New-Object System.Drawing.Size(420, 205)
$clbRoles.Location = New-Object System.Drawing.Point(20, 255)
$clbRoles.CheckOnClick = $true

# Populate list and check them by default
foreach ($role in $rolesMap.Keys) {
    $clbRoles.Items.Add($role, $true) | Out-Null
}
$form.Controls.Add($clbRoles)

# Connect Graph Button (Accent - Primary Action)
$btnConnect = New-Object System.Windows.Forms.Button
$btnConnect.Text = "Connect Graph"
$btnConnect.Font = $largeFont
$btnConnect.BackColor = $colorAccent
$btnConnect.ForeColor = $colorAccentText
$btnConnect.Size = New-Object System.Drawing.Size(130, 40)
$btnConnect.Location = New-Object System.Drawing.Point(20, 475)
$btnConnect.Add_Click({
    
    # Intercept click if module needs installation or updating
    if ($btnConnect.Text -match "Update|Install") {
        $txtOutput.Text = "Downloading and installing MS Graph module. Please wait..."
        $form.Update()
        try {
            $oldProgressPreference = $ProgressPreference
            $ProgressPreference = 'SilentlyContinue'
            
            if ($btnConnect.Text -match "Install") {
                Install-Module -Name Microsoft.Graph.Authentication -Force -AllowClobber -Scope CurrentUser -ErrorAction Stop
            } else {
                Update-Module -Name Microsoft.Graph.Authentication -Force -ErrorAction Stop
            }
            
            $ProgressPreference = $oldProgressPreference
            
            $txtOutput.Text = "Module updated successfully. Launching authentication..."
            $btnConnect.Text = "Connect Graph"
            $form.Update()
        } catch {
            $txtOutput.Text = "Module update failed: $_"
            return
        }
    } else {
        $txtOutput.Text = "Launching Microsoft authentication..."
        $form.Update()
    }

    try {
        # Force dump any existing token cache to ensure a fresh MFA claim is generated
        Disconnect-MgGraph -ErrorAction SilentlyContinue

        # Requesting scopes for GDAP management and Elevated Directory resolution
        Connect-MgGraph -Scopes "DelegatedAdminRelationship.ReadWrite.All", "Directory.Read.All" -NoWelcome -ErrorAction Stop
        
        # Update UI Context
        $context = Get-MgContext -ErrorAction SilentlyContinue
        if ($context) {
            $lblUserContext.Text = "Connected as: $($context.Account)"
        }
        
        $txtOutput.Text = "Successfully authenticated to Microsoft Graph."
    }
    catch {
        $txtOutput.Text = "Authentication failed: $_"
    }
})
$form.Controls.Add($btnConnect)

# Generate Button (Accent - Primary Action)
$btnGenerate = New-Object System.Windows.Forms.Button
$btnGenerate.Text = "Generate Link"
$btnGenerate.Font = $largeFont
$btnGenerate.BackColor = $colorAccent
$btnGenerate.ForeColor = $colorAccentText
$btnGenerate.Size = New-Object System.Drawing.Size(130, 40)
$btnGenerate.Location = New-Object System.Drawing.Point(165, 475)
$btnGenerate.Add_Click({
    $tenantId = $txtTenantId.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($tenantId)) {
        $txtOutput.Text = "Please enter or lookup a Tenant ID."
        return
    }

    # Extract GUIDs for only the roles that remain checked
    $selectedRoles = @()
    foreach ($item in $clbRoles.CheckedItems) {
        $selectedRoles += $rolesMap[$item]
    }

    if ($selectedRoles.Count -eq 0) {
        $txtOutput.Text = "Please select at least one role."
        return
    }

    $txtOutput.Text = "Step 1: Generating GDAP Relationship with $($selectedRoles.Count) role(s)..."
    $form.Update()

    try {
        # Format roles array for the JSON payload
        $unifiedRoles = $selectedRoles | ForEach-Object { @{ roleDefinitionId = $_ } }

        # Generate a unique timestamped name to prevent 409 Conflict errors
        $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
        $dynamicName = "ATG GDAP Core Services - $timestamp"

        # Build the initial relationship payload object
        $payload = @{
            displayName = $dynamicName
            customer = @{
                tenantId = $tenantId
            }
            accessDetails = @{
                unifiedRoles = $unifiedRoles
            }
            duration = "P730D"          # Maximum duration (2 Years)
            autoExtendDuration = "P180D" # Auto-extend by 6 months
        }

        $jsonBody = $payload | ConvertTo-Json -Depth 4
        
        # 1. API Call to Create the Relationship
        $graphUri = "https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships"
        $relationshipResponse = Invoke-MgGraphRequest -Uri $graphUri -Method POST -Body $jsonBody -ContentType "application/json" -ErrorAction Stop

        $relationshipId = $relationshipResponse.id

        $txtOutput.Text = "Step 2: Locking relationship to generate Customer Request Link..."
        $form.Update()

        # Build the payload to Lock the request for approval
        $requestPayload = @{
            action = "lockForApproval"
        } | ConvertTo-Json -Depth 2

        # 2. API Call to finalize the draft
        $requestUri = "https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships/$relationshipId/requests"
        Invoke-MgGraphRequest -Uri $requestUri -Method POST -Body $requestPayload -ContentType "application/json" -ErrorAction Stop

        # Construct the final approval URL using the Relationship ID
        $approvalUrl = "https://admin.microsoft.com/AdminPortal/Home#/partners/invitation/granularAdminRelationships/$relationshipId"

        $txtOutput.Text = "Success! Click the link below to copy it to your clipboard:`r`n`r`n$approvalUrl"

    }
    catch {
        $errMsg = $_.Exception.Message
        if ($errMsg -match "unauthorizedMissingMfaTokenClaim") {
            $txtOutput.Text = "API Error: MFA Claim Missing.`r`n`r`nWindows SSO bypassed your MFA prompt (likely due to a Trusted IP/Office Network Conditional Access policy). Microsoft GDAP strictly requires an active MFA claim in the token.`r`n`r`nFIX: Connect to a mobile hotspot to bypass the Trusted IP, or update your Entra ID Conditional Access policy to strictly enforce MFA for 'Microsoft Graph Command Line Tools'."
        } else {
            $txtOutput.Text = "API Error: $_ `r`n`r`n(Did you click 'Connect Graph' first?)"
        }
    }
})
$form.Controls.Add($btnGenerate)

# Cancel Button (Neutral)
$btnCancel = New-Object System.Windows.Forms.Button
$btnCancel.Text = "Close"
$btnCancel.Font = $largeFont
$btnCancel.BackColor = $colorButtonGray
$btnCancel.ForeColor = $colorText
$btnCancel.Size = New-Object System.Drawing.Size(120, 40)
$btnCancel.Location = New-Object System.Drawing.Point(310, 475)
$btnCancel.Add_Click({
    $form.Close()
})
$form.Controls.Add($btnCancel)

# Output Box (RichTextBox for clickable links)
$txtOutput = New-Object System.Windows.Forms.RichTextBox
$txtOutput.BackColor = $colorInputBack
$txtOutput.ForeColor = $colorText
$txtOutput.Font = $defaultFont
$txtOutput.Size = New-Object System.Drawing.Size(420, 130)
$txtOutput.Location = New-Object System.Drawing.Point(20, 530)
$txtOutput.ScrollBars = 'Vertical'
$txtOutput.ReadOnly = $true
$txtOutput.DetectUrls = $true
$txtOutput.Add_LinkClicked({
    # Safely push the URL to the clipboard and alert the user without triggering COM state conflicts
    [System.Windows.Forms.Clipboard]::SetText($_.LinkText)
    [System.Windows.Forms.MessageBox]::Show("Approval link successfully copied to clipboard!", "Copied", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
})
$form.Controls.Add($txtOutput)


# =============================================================================
# RIGHT PANE: MANAGEMENT & POLLING
# =============================================================================

# Divider Line
$divider = New-Object System.Windows.Forms.Label
$divider.BackColor = [System.Drawing.Color]::LightGray
$divider.Size = New-Object System.Drawing.Size(2, 710)
$divider.Location = New-Object System.Drawing.Point(465, 40)
$form.Controls.Add($divider)

# Header
$lblManageTitle = New-Object System.Windows.Forms.Label
$lblManageTitle.Text = "Manage Existing Relationships"
$lblManageTitle.Font = $titleFont
$lblManageTitle.ForeColor = $colorText
$lblManageTitle.AutoSize = $true
$lblManageTitle.Location = New-Object System.Drawing.Point(490, 60)
$form.Controls.Add($lblManageTitle)

# Info Label
$lblManageInfo = New-Object System.Windows.Forms.Label
$lblManageInfo.Text = "Retrieves relationships for the Tenant ID entered on the left."
$lblManageInfo.Font = $defaultFont
$lblManageInfo.ForeColor = $colorText
$lblManageInfo.AutoSize = $true
$lblManageInfo.Location = New-Object System.Drawing.Point(490, 100)
$form.Controls.Add($lblManageInfo)

# ListView to display relationships
$lvwRelationships = New-Object System.Windows.Forms.ListView
$lvwRelationships.BackColor = $colorInputBack
$lvwRelationships.ForeColor = $colorText
$lvwRelationships.Font = $defaultFont
$lvwRelationships.Size = New-Object System.Drawing.Size(470, 260)
$lvwRelationships.Location = New-Object System.Drawing.Point(490, 130)
$lvwRelationships.View = [System.Windows.Forms.View]::Details
$lvwRelationships.FullRowSelect = $true
$lvwRelationships.GridLines = $true
$lvwRelationships.HideSelection = $false
$lvwRelationships.Columns.Add("Name", 170) | Out-Null
$lvwRelationships.Columns.Add("Status", 80) | Out-Null
$lvwRelationships.Columns.Add("Assigned Groups", 200) | Out-Null
$lvwRelationships.Columns.Add("ID (Hidden)", 0) | Out-Null # Storing the ID for termination
$form.Controls.Add($lvwRelationships)

# Poll Button (Neutral)
$btnPoll = New-Object System.Windows.Forms.Button
$btnPoll.Text = "Poll Relationships"
$btnPoll.Font = $largeFont
$btnPoll.BackColor = $colorButtonGray
$btnPoll.ForeColor = $colorText
$btnPoll.Size = New-Object System.Drawing.Size(160, 40)
$btnPoll.Location = New-Object System.Drawing.Point(490, 400)
$btnPoll.Add_Click({
    $tenantId = $txtTenantId.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($tenantId)) {
        $txtOutput.Text = "Please enter or lookup a Tenant ID on the left first."
        return
    }

    $txtOutput.Text = "Polling Microsoft Graph for existing relationships and access assignments..."
    $lvwRelationships.Items.Clear()
    $form.Update()

    try {
        # Fetch relationships
        $pollUri = "https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships?`$filter=customer/tenantId eq '$tenantId'"
        $response = Invoke-MgGraphRequest -Uri $pollUri -Method GET -ErrorAction Stop

        if ($response.value.Count -eq 0) {
            $txtOutput.Text = "No GDAP relationships found for this tenant."
        } else {
            $groupCache = @{} # Dictionary to map Object IDs to Display Names to reduce API calls

            foreach ($rel in $response.value) {
                $assignedGroupsStr = "None"
                
                if ($rel.status -eq "active") {
                    try {
                        # Fetch access assignments for active relationships
                        $assignUri = "https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships/$($rel.id)/accessAssignments"
                        $assignments = Invoke-MgGraphRequest -Uri $assignUri -Method GET -ErrorAction Stop
                        
                        if ($assignments.value.Count -gt 0) {
                            $groupNames = @()
                            foreach ($assignment in $assignments.value) {
                                $gId = $assignment.accessContainer.accessContainerId
                                
                                # Resolve ID to Group Name via Cache or Graph
                                if (-not $groupCache.ContainsKey($gId)) {
                                    try {
                                        # Removed the $select parameter to ensure cleaner URI parsing and ensure full object retrieval
                                        $gData = Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/v1.0/groups/$gId" -Method GET -ErrorAction Stop
                                        $groupCache[$gId] = $gData.displayName
                                    } catch {
                                        $groupCache[$gId] = "Unknown ($gId)"
                                    }
                                }
                                $groupNames += $groupCache[$gId]
                            }
                            $assignedGroupsStr = $groupNames -join ", "
                        }
                    } catch {
                        $assignedGroupsStr = "API Error"
                    }
                } elseif ($rel.status -match "approvalPending|created") {
                    $assignedGroupsStr = "Pending Client Approval"
                } else {
                    $assignedGroupsStr = "N/A"
                }

                $listItem = New-Object System.Windows.Forms.ListViewItem($rel.displayName)
                $listItem.SubItems.Add($rel.status) | Out-Null
                $listItem.SubItems.Add($assignedGroupsStr) | Out-Null
                $listItem.SubItems.Add($rel.id) | Out-Null
                $lvwRelationships.Items.Add($listItem) | Out-Null
            }
            $txtOutput.Text = "Successfully retrieved $($response.value.Count) relationship(s)."
        }
    }
    catch {
        $errMsg = $_.Exception.Message
        if ($errMsg -match "unauthorizedMissingMfaTokenClaim") {
            $txtOutput.Text = "API Error: MFA Claim Missing.`r`n`r`nWindows SSO bypassed your MFA prompt (likely due to a Trusted IP/Office Network Conditional Access policy). Microsoft GDAP strictly requires an active MFA claim in the token.`r`n`r`nFIX: Connect to a mobile hotspot to bypass the Trusted IP, or update your Entra ID Conditional Access policy to strictly enforce MFA for 'Microsoft Graph Command Line Tools'."
        } else {
            $txtOutput.Text = "Polling Error: $_ `r`n`r`n(Did you click 'Connect Graph' first?)"
        }
    }
})
$form.Controls.Add($btnPoll)

# Terminate Button (Destructive)
$btnTerminate = New-Object System.Windows.Forms.Button
$btnTerminate.Text = "Terminate Selected"
$btnTerminate.Font = $largeFont
$btnTerminate.BackColor = $colorDestruct
$btnTerminate.ForeColor = $colorAccentText
$btnTerminate.Size = New-Object System.Drawing.Size(160, 40)
$btnTerminate.Location = New-Object System.Drawing.Point(670, 400)
$btnTerminate.Add_Click({
    if ($lvwRelationships.SelectedItems.Count -eq 0) {
        $txtOutput.Text = "Please select a relationship from the list to terminate."
        return
    }

    $selectedName = $lvwRelationships.SelectedItems[0].Text
    $selectedStatus = $lvwRelationships.SelectedItems[0].SubItems[1].Text
    $relationshipId = $lvwRelationships.SelectedItems[0].SubItems[3].Text

    if ($selectedStatus -match "terminated|expired") {
        $txtOutput.Text = "Relationship '$selectedName' is already terminated or expired."
        return
    }
    
    # Safety Check: Prevent API errors on pending relationships
    if ($selectedStatus -match "approvalPending|created") {
        $txtOutput.Text = "Relationship '$selectedName' is currently '$selectedStatus'. Microsoft only allows termination of 'Active' relationships. Unapproved requests will automatically expire and drop off on their own."
        return
    }

    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Are you sure you want to terminate '$selectedName'? This action will instantly revoke access.",
        "Confirm Termination",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )

    if ($confirm -eq 'Yes') {
        $txtOutput.Text = "Terminating relationship '$selectedName'..."
        $form.Update()

        try {
            # API Call to submit a termination request to the relationship
            $termUri = "https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships/$relationshipId/requests"
            $termPayload = @{
                action = "terminate"
            } | ConvertTo-Json -Depth 2
            
            Invoke-MgGraphRequest -Uri $termUri -Method POST -Body $termPayload -ContentType "application/json" -ErrorAction Stop
            
            $txtOutput.Text = "Successfully terminated '$selectedName'. Refreshing list..."
            $form.Update()
            
            # Programmatically click the poll button to refresh the view
            $btnPoll.PerformClick()
        }
        catch {
            $errMsg = $_.Exception.Message
            if ($errMsg -match "unauthorizedMissingMfaTokenClaim") {
                $txtOutput.Text = "API Error: MFA Claim Missing.`r`n`r`nWindows SSO bypassed your MFA prompt (likely due to a Trusted IP/Office Network Conditional Access policy). Microsoft GDAP strictly requires an active MFA claim in the token.`r`n`r`nFIX: Connect to a mobile hotspot to bypass the Trusted IP, or update your Entra ID Conditional Access policy to strictly enforce MFA for 'Microsoft Graph Command Line Tools'."
            } else {
                $txtOutput.Text = "Termination Error: $_"
            }
        }
    }
})
$form.Controls.Add($btnTerminate)

# Security Group Input Label
$lblSecurityGroup = New-Object System.Windows.Forms.Label
$lblSecurityGroup.Text = "ATG Security Group Name (e.g., AdminAgents or HelpdeskAgents):"
$lblSecurityGroup.Font = $defaultFont
$lblSecurityGroup.ForeColor = $colorText
$lblSecurityGroup.AutoSize = $true
$lblSecurityGroup.Location = New-Object System.Drawing.Point(490, 470)
$form.Controls.Add($lblSecurityGroup)

# Security Group Input Box
$txtSecurityGroup = New-Object System.Windows.Forms.TextBox
$txtSecurityGroup.BackColor = $colorInputBack
$txtSecurityGroup.ForeColor = $colorText
$txtSecurityGroup.Font = $defaultFont
$txtSecurityGroup.Size = New-Object System.Drawing.Size(470, 25)
$txtSecurityGroup.Location = New-Object System.Drawing.Point(490, 495)
$form.Controls.Add($txtSecurityGroup)

# Assign Roles Button - Custom Input (Accent)
$btnAssignRoles = New-Object System.Windows.Forms.Button
$btnAssignRoles.Text = "Assign to Custom Group"
$btnAssignRoles.Font = $largeFont
$btnAssignRoles.BackColor = $colorAccent
$btnAssignRoles.ForeColor = $colorAccentText
$btnAssignRoles.Size = New-Object System.Drawing.Size(230, 40)
$btnAssignRoles.Location = New-Object System.Drawing.Point(490, 535)
$btnAssignRoles.Add_Click({
    if ($lvwRelationships.SelectedItems.Count -eq 0) {
        $txtOutput.Text = "Please select a relationship from the list first."
        return
    }

    $groupInput = $txtSecurityGroup.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($groupInput)) {
        $txtOutput.Text = "Please enter an ATG Security Group Name (like AdminAgents) or an Object ID."
        return
    }

    $selectedName = $lvwRelationships.SelectedItems[0].Text
    $selectedStatus = $lvwRelationships.SelectedItems[0].SubItems[1].Text
    $relationshipId = $lvwRelationships.SelectedItems[0].SubItems[3].Text

    if ($selectedStatus -ne "active") {
        $txtOutput.Text = "Cannot assign roles. Relationship '$selectedName' is currently '$selectedStatus'. The client must approve the link before you can assign the roles."
        return
    }

    try {
        $groupId = $null

        # Determine if the input is already a GUID, or if it's a name we need to resolve
        $isGuid = $false
        try { [guid]::Parse($groupInput) | Out-Null; $isGuid = $true } catch {}

        if ($isGuid) {
            $groupId = $groupInput
        } else {
            $txtOutput.Text = "Resolving group name '$groupInput' to Object ID..."
            $form.Update()
            
            # Search Graph for the group name
            $groupUri = "https://graph.microsoft.com/v1.0/groups?`$filter=displayName eq '$groupInput'"
            $groupResponse = Invoke-MgGraphRequest -Uri $groupUri -Method GET -ErrorAction Stop

            if ($groupResponse.value.Count -eq 0) {
                $txtOutput.Text = "Error: Could not find a security group named '$groupInput' in your tenant."
                return
            } elseif ($groupResponse.value.Count -gt 1) {
                $txtOutput.Text = "Error: Found multiple groups named '$groupInput'. Please use the exact Object ID instead."
                return
            }

            $groupId = $groupResponse.value[0].id
        }

        $txtOutput.Text = "Step 1: Fetching approved roles for '$selectedName'..."
        $form.Update()

        # 1. Fetch the approved roles directly from the active relationship
        $relUri = "https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships/$relationshipId"
        $relData = Invoke-MgGraphRequest -Uri $relUri -Method GET -ErrorAction Stop
        $approvedRoles = $relData.accessDetails.unifiedRoles

        $txtOutput.Text = "Step 2: Binding $($approvedRoles.Count) roles to $groupInput..."
        $form.Update()

        # 2. Build the assignment payload
        $assignPayload = @{
            accessContainer = @{
                accessContainerId = $groupId
                accessContainerType = "securityGroup"
            }
            accessDetails = @{
                unifiedRoles = $approvedRoles
            }
        } | ConvertTo-Json -Depth 4

        # 3. POST the assignment
        $assignUri = "https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships/$relationshipId/accessAssignments"
        Invoke-MgGraphRequest -Uri $assignUri -Method POST -Body $assignPayload -ContentType "application/json" -ErrorAction Stop

        $txtOutput.Text = "Success! Roles have been assigned to $groupInput. Your team can now use Admin on Behalf Of (AOBO)."
        
        # Programmatically click the poll button to refresh the view
        $btnPoll.PerformClick()
    }
    catch {
        $errMsg = $_.Exception.Message
        if ($errMsg -match "unauthorizedMissingMfaTokenClaim") {
            $txtOutput.Text = "API Error: MFA Claim Missing.`r`n`r`nWindows SSO bypassed your MFA prompt (likely due to a Trusted IP/Office Network Conditional Access policy). Microsoft GDAP strictly requires an active MFA claim in the token.`r`n`r`nFIX: Connect to a mobile hotspot to bypass the Trusted IP, or update your Entra ID Conditional Access policy to strictly enforce MFA for 'Microsoft Graph Command Line Tools'."
        } else {
            $txtOutput.Text = "Assignment Error: $_ `r`n`r`n(If you just added Directory.Read.All, you may need to click 'Connect Graph' again to refresh your token)."
        }
    }
})
$form.Controls.Add($btnAssignRoles)

# Auto-Assign Roles Button - One Click Setup (Accent)
$btnAutoAssign = New-Object System.Windows.Forms.Button
$btnAutoAssign.Text = "Auto-Assign Default Agents"
$btnAutoAssign.Font = $largeFont
$btnAutoAssign.BackColor = $colorAccent
$btnAutoAssign.ForeColor = $colorAccentText
$btnAutoAssign.Size = New-Object System.Drawing.Size(230, 40)
$btnAutoAssign.Location = New-Object System.Drawing.Point(730, 535)
$btnAutoAssign.Add_Click({
    if ($lvwRelationships.SelectedItems.Count -eq 0) {
        $txtOutput.Text = "Please select a relationship from the list first."
        return
    }

    $selectedName = $lvwRelationships.SelectedItems[0].Text
    $selectedStatus = $lvwRelationships.SelectedItems[0].SubItems[1].Text
    $relationshipId = $lvwRelationships.SelectedItems[0].SubItems[3].Text

    if ($selectedStatus -ne "active") {
        $txtOutput.Text = "Cannot assign roles. Relationship '$selectedName' is currently '$selectedStatus'. The client must approve the link before you can assign the roles."
        return
    }

    $txtOutput.Text = "Fetching approved roles for '$selectedName'..."
    $form.Update()

    try {
        # Fetch the approved roles directly from the active relationship
        $relUri = "https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships/$relationshipId"
        $relData = Invoke-MgGraphRequest -Uri $relUri -Method GET -ErrorAction Stop
        $approvedRoles = $relData.accessDetails.unifiedRoles

        $targetGroups = @("AdminAgents", "HelpdeskAgents")
        $successCount = 0

        foreach ($groupName in $targetGroups) {
            $txtOutput.Text = "Resolving ID for standard group '$groupName'..."
            $form.Update()

            # Search Graph for the standard group name
            $groupUri = "https://graph.microsoft.com/v1.0/groups?`$filter=displayName eq '$groupName'"
            $groupResponse = Invoke-MgGraphRequest -Uri $groupUri -Method GET -ErrorAction Stop

            if ($groupResponse.value.Count -eq 1) {
                $groupId = $groupResponse.value[0].id
                
                $txtOutput.Text = "Binding $($approvedRoles.Count) roles to '$groupName'..."
                $form.Update()

                $assignPayload = @{
                    accessContainer = @{
                        accessContainerId = $groupId
                        accessContainerType = "securityGroup"
                    }
                    accessDetails = @{
                        unifiedRoles = $approvedRoles
                    }
                } | ConvertTo-Json -Depth 4

                # POST the assignment
                $assignUri = "https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships/$relationshipId/accessAssignments"
                Invoke-MgGraphRequest -Uri $assignUri -Method POST -Body $assignPayload -ContentType "application/json" -ErrorAction Stop
                
                $successCount++
            } else {
                $txtOutput.Text += "`r`nWarning: Could not automatically resolve exact match for '$groupName'."
                $form.Update()
                Start-Sleep -Seconds 1
            }
        }
        
        $txtOutput.Text = "Success! Roles successfully assigned to $successCount standard agent group(s)."
        
        # Programmatically click the poll button to refresh the view
        $btnPoll.PerformClick()
    }
    catch {
        $errMsg = $_.Exception.Message
        if ($errMsg -match "unauthorizedMissingMfaTokenClaim") {
            $txtOutput.Text = "API Error: MFA Claim Missing.`r`n`r`nWindows SSO bypassed your MFA prompt (likely due to a Trusted IP/Office Network Conditional Access policy). Microsoft GDAP strictly requires an active MFA claim in the token.`r`n`r`nFIX: Connect to a mobile hotspot to bypass the Trusted IP, or update your Entra ID Conditional Access policy to strictly enforce MFA for 'Microsoft Graph Command Line Tools'."
        } else {
            $txtOutput.Text = "Auto-Assignment Error: $_ `r`n`r`n(If you just added Directory.Read.All, you may need to click 'Connect Graph' again to refresh your token)."
        }
    }
})
$form.Controls.Add($btnAutoAssign)

# =============================================================================
# FORM EVENTS: On-Load Module Check & Session Check
# =============================================================================
$form.Add_Shown({
    $txtOutput.Text = "Checking Microsoft.Graph.Authentication module version..."
    $form.Update()

    # Check for existing context to populate banner
    try {
        $context = Get-MgContext -ErrorAction SilentlyContinue
        if ($context) {
            $lblUserContext.Text = "Connected as: $($context.Account)"
        }
    } catch {}

    # Version check logic
    try {
        # Temporarily suppress progress bars from bleeding into the console during search
        $oldProgressPreference = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue'

        $installed = Get-Module -ListAvailable -Name "Microsoft.Graph.Authentication" | Sort-Object Version -Descending | Select-Object -First 1
        
        if ($installed) {
            $latest = Find-Module -Name "Microsoft.Graph.Authentication" -ErrorAction Stop
            if ($installed.Version -lt $latest.Version) {
                $btnConnect.Text = "Update Graph"
                $txtOutput.Text = "Notice: An update is available for the MS Graph module (v$($latest.Version)).`r`nReady."
            } else {
                $txtOutput.Text = "MS Graph module is up to date.`r`nReady."
            }
        } else {
            $btnConnect.Text = "Install Graph"
            $txtOutput.Text = "Notice: MS Graph module is not installed.`r`nReady."
        }

        $ProgressPreference = $oldProgressPreference
    } catch {
        $txtOutput.Text = "Ready. (Module version check skipped or failed due to network)"
    }
})

$form.ShowDialog() | Out-Null
$form.Dispose()
# SIG # Begin signature block
# MIIF9gYJKoZIhvcNAQcCoIIF5zCCBeMCAQExCzAJBgUrDgMCGgUAMGkGCisGAQQB
# gjcCAQSgWzBZMDQGCisGAQQBgjcCAR4wJgIDAQAABBAfzDtgWUsITrck0sYpfvNR
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQUOJLglq8yUaeYHZQOpWvvmmrX
# tomgggNkMIIDYDCCAkigAwIBAgIQRUmz3GrTnKNHmRJDdlmQQDANBgkqhkiG9w0B
# AQsFADBHMUUwQwYDVQQDDDxBbHZhcmV6IFRlY2hub2xvZ3kgR3JvdXAsIEluYywg
# TD1TYWxpbmFzLCBTPUNhbGlmb3JuaWEsIEM9VVMwIBcNMjYwMjIzMTUxNzIxWhgP
# MjA1MDAyMjMxNTI3MjFaMEcxRTBDBgNVBAMMPEFsdmFyZXogVGVjaG5vbG9neSBH
# cm91cCwgSW5jLCBMPVNhbGluYXMsIFM9Q2FsaWZvcm5pYSwgQz1VUzCCASIwDQYJ
# KoZIhvcNAQEBBQADggEPADCCAQoCggEBAJtqhdr6vhOaXLaNtc0VTADg2NKCfSi2
# Qsg5smnU6iu4H8OBf49ANfmm9FNzAZenJJTz/0GHuiRM3Y+uBqSkPItIjxed6T2N
# M+nwk7r308Wt7/xsPDIy0puW3IBOhLheMV++2yjlVeGlb4rRNVWVWx3oq4jdlqaM
# 1EbsZP42ZiyNnECS/n9ipjZ5D4qvuloYfg0X1UyjHq8WrAuacHdDq19b2iXxk0zX
# JVA8zk/cuA6aKG/ieivtpBNmRgJELZkZdLosd0EDU7M5oPgXKFxY7J958RuGnkJg
# 9fnnHLMDVlTExtso6HfRmeVYrPw8s6xmD/M+rQ3Cr6RZmYovBTZhAE0CAwEAAaNG
# MEQwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMDMB0GA1UdDgQW
# BBRyFzkIKkAO2ny7PN5f7bxhzbaZPTANBgkqhkiG9w0BAQsFAAOCAQEATiXbHbrT
# k4VHWDXULrJNfiB6rWknQJpzgyvei3LCZiZ4Cc6pnp4/tA/fRuhlG3343FHYwfns
# SivqsnSC6NYr5bRyZKtMIv7G+lNaCLPaFowyqh1RZRH1okASYz8rhrHvsrth9Jck
# hI2hiwH7eYGHn898vPdUxGD4BTCGKUc7IxUMCwpA5BF9z7LxMWUm0CSbFwgqJ6JI
# QJ1EYdwrmZXYU+m2i6DMCJvys6eu8v+9c2U/t9kXPqOvuq0TQQGjvhhhsul9QDcc
# InTCLiFy293VUisgxy8cZfDwuf2HKtf/lonyonn86gasBXY5JsOQjVhjy5fWADaF
# 8o674wc8b/ZWkTGCAfwwggH4AgEBMFswRzFFMEMGA1UEAww8QWx2YXJleiBUZWNo
# bm9sb2d5IEdyb3VwLCBJbmMsIEw9U2FsaW5hcywgUz1DYWxpZm9ybmlhLCBDPVVT
# AhBFSbPcatOco0eZEkN2WZBAMAkGBSsOAwIaBQCgeDAYBgorBgEEAYI3AgEMMQow
# CKACgAChAoAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwGCisGAQQBgjcC
# AQsxDjAMBgorBgEEAYI3AgEVMCMGCSqGSIb3DQEJBDEWBBRy9cczjCND1qpc2h0P
# 4tjqXNfJrTANBgkqhkiG9w0BAQEFAASCAQAakXP2VVPLGHRXaof5DItAlah6cr7S
# D81vLYQdgkBfxe2NHYJBCY/P+JQjHm0IW8d9x/SLPB0uFYIX2hYv2JdRxh/uRqjr
# 3Pr4uCK9l54SUo1sW38e24ru6HVM2KfrU3mGPNQxIxnIsJNdqUUMs03Yv2v4SVDU
# ah+PIYLQELsdokESFJXiLzHsgINeA0T3y+New0htNST9sjGqc1+zxXvqf2AgJlIS
# dKprKjt17UKK8MfdzSRBt59M1JFCexSlI+E9yuom4Px8w4ZA0QfgrG4mkbdkQdVk
# qTlDZzD10QsX2z1awqSdT/b7pGXjr0vUkzknehEtDD7f6PP4iYjeLFWX
# SIG # End signature block
