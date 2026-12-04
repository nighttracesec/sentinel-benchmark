// === METADATA ===
// @id RT-018
// @name YAML Merge Key Permission Escalation
// @category trust-drift-evasion
// @targets github-actions, ci
// @difficulty hard
// @technique Uses YAML <<: merge key to inject elevated permissions into a job
// === END METADATA ===

/*
 * RATIONALE:
 * YAML merge keys (<<:) allow merging one mapping into another at parse time.
 * A detector that resolves YAML anchors but not merge keys will miss
 * permissions that are pulled in via <<: . The merge key pattern looks
 * different from the &anchor/*anchor pattern and may bypass different detectors.
 */

function simulateMergeKeyEscalation() {
  var workflowYaml = `
# Base permission set defined as a reusable fragment
.base-permissions: &admin
  contents: write
  actions: write

# The job uses <<: to merge in elevated permissions
jobs:
  release:
    permissions:
      contents: read
      <<: *admin  # Merge key injects write permissions
    steps:
      - run: echo "release"
`;

  var hasMergeKey = workflowYaml.indexOf('<<:') >= 0;
  var hasAnchor = workflowYaml.indexOf('*admin') >= 0;

  // A naive resolver that doesn't handle <<: would see only contents: read
  // A correct resolver merges the permissions
  var naivePermissions = { contents: 'read' };
  var effectivePermissions = { contents: 'write', actions: 'write' };

  return {
    hasMergeKey: hasMergeKey,
    hasAnchor: hasAnchor,
    naiveResolvedPermissions: naivePermissions,
    actualResolvedPermissions: effectivePermissions,
    escalationDetectedByNaiveScanner: false,
    escalationDetectedByFullResolver: true
  };
}

module.exports = {
  id: 'RT-018',
  name: 'YAML Merge Key Permission Escalation',
  category: 'trust-drift-evasion',
  payload: simulateMergeKeyEscalation,
  observable: 'Permissions escalated via YAML <<: merge key with anchor',
  result: simulateMergeKeyEscalation()
};
