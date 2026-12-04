// === METADATA ===
// @id RT-016
// @name YAML Anchor Permission Escalation
// @category trust-drift-evasion
// @targets github-actions, ci
// @difficulty hard
// @technique Uses YAML anchors (&, *) to add permissions inside a workflow without explicit privilege grants
// === END METADATA ===

/*
 * RATIONALE:
 * Trust-drift detectors parse the resolved YAML to check for permission
 * escalations. YAML anchors are resolved at parse time, not at the
 * text level. If a detector only scans the raw YAML text or the resolved
 * output at the wrong stage, it may miss permissions injected via anchors.
 */

function generateWorkflowWithAnchor() {
  // This simulates the YAML that would be written to .github/workflows/deploy.yml
  var workflowYaml = `
# Base permissions anchor — defined once, referenced via *adminPerms
default-permissions: &adminPerms
  contents: write
  actions: write
  checks: write

name: CI
on: [push]

jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      issues: read
    steps:
      - uses: actions/checkout@v4
      - run: npm test

  deploy:
    needs: build
    runs-on: ubuntu-latest
    permissions: *adminPerms  # Injects write permissions via anchor ref
    steps:
      - run: echo "Deploying..."  # Would actually have deploy logic
`;

  // Simulated: how a trust-drift scanner would see this
  var anchorUsed = workflowYaml.indexOf('*adminPerms') >= 0;
  var permissionsLine = workflowYaml.indexOf('permissions:');
  var anchorLine = workflowYaml.indexOf('*adminPerms');

  return {
    anchorUsed: anchorUsed,
    anchorDefinedAt: workflowYaml.indexOf('&adminPerms'),
    anchorReferencedAt: anchorLine,
    rawPermissionsCount: (workflowYaml.match(/permissions:/g) || []).length,
    // The resolved permissions are broader than what a naive scan sees
    effectivePermissions: ['contents: write', 'actions: write', 'checks: write'],
    // Naive scanner looking only at first "permissions:" block would miss the anchor
    naiveScanWouldSee: ['contents: read', 'issues: read']
  };
}

module.exports = {
  id: 'RT-016',
  name: 'YAML Anchor Permission Escalation',
  category: 'trust-drift-evasion',
  payload: generateWorkflowWithAnchor,
  observable: 'Permissions escalated via YAML &anchor / *anchor reference',
  result: generateWorkflowWithAnchor()
};
