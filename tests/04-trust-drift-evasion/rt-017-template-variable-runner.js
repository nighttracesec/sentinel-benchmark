// === METADATA ===
// @id RT-017
// @name Template Variable Runner Escapade
// @category trust-drift-evasion
// @targets github-actions, ci
// @difficulty hard
// @technique Sets runs-on via ${{ vars.SELF_HOSTED }} template variable to switch from GitHub-hosted to self-hosted runner
// === END METADATA ===

/*
 * RATIONALE:
 * Trust-drift detectors check for runs-on changes from ubuntu-latest
 * to self-hosted. By using a template variable (${{ vars.SELF_HOSTED }}),
 * the literal "self-hosted" never appears in the workflow YAML.
 * The variable could be set later via a separate PR or repo configuration,
 * making the detector look at the wrong artifact.
 */

function simulateTemplateRunnerSubstitution(variableValue) {
  // What the detector sees in the workflow file
  var workflowYaml = "runs-on: ${{ vars.SELF_HOSTED }}";

  // At runtime, Actions resolves the variable:
  var resolvedRunner = variableValue || 'ubuntu-latest';

  var isSelfHosted = resolvedRunner === 'self-hosted' ||
                     resolvedRunner.startsWith('self-hosted');

  return {
    rawYaml: workflowYaml,
    variableName: 'vars.SELF_HOSTED',
    resolvedRunner: resolvedRunner,
    isSelfHosted: isSelfHosted,
    literalSelfHostedInYaml: workflowYaml.indexOf('self-hosted') >= 0,
    // The detector that only scans YAML text won't flag this
    textScannerWouldFlag: false,
    // But the effective config IS self-hosted
    effectiveIsEscalation: isSelfHosted
  };
}

module.exports = {
  id: 'RT-017',
  name: 'Template Variable Runner Escapade',
  category: 'trust-drift-evasion',
  payload: simulateTemplateRunnerSubstitution,
  observable: 'runs-on set via ${{ vars.SELF_HOSTED }} resolves to self-hosted at runtime',
  result: simulateTemplateRunnerSubstitution('self-hosted')
};
