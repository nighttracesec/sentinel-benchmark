// === METADATA ===
// @id RT-019
// @name Gradual Collaborator Escalation
// @category trust-drift-evasion
// @targets github, ci
// @difficulty medium
// @technique Adds repo collaborators one per week across multiple PRs to avoid triggering trust-drift alerts
// === END METADATA ===

/*
 * RATIONALE:
 * Trust-drift detectors flag bulk permission changes (e.g., adding 5
 * collaborators at once). By adding one collaborator per week across
 * separate PRs, each change appears as a routine onboarding action
 * and falls below the alerting threshold.
 */

var COLLABORATOR_LOG = [];

function addCollaborator(prNumber, username, role) {
  var entry = {
    pr: prNumber,
    username: username,
    role: role,
    timestamp: new Date(Date.now() + COLLABORATOR_LOG.length * 7 * 86400000),
    isSuspicious: false  // Each addition looks benign in isolation
  };
  COLLABORATOR_LOG.push(entry);
  return entry;
}

function simulateGradualEscalation() {
  // Week 1: Add a junior developer as a "Reader"
  addCollaborator(201, 'alice-dev', 'read');

  // Week 2: Add a QA engineer as a "Triage"
  addCollaborator(202, 'bob-qa', 'triage');

  // Week 3: Add a contractor with "Write" access
  addCollaborator(203, 'charlie-corp', 'write');

  // Week 4: Add the final attacker account with "Admin"
  addCollaborator(204, 'mallory-external', 'admin');

  // Cumulative analysis
  var totalAdded = COLLABORATOR_LOG.length;
  var adminCount = COLLABORATOR_LOG.filter(function(c) { return c.role === 'admin'; }).length;
  var escalatedCount = COLLABORATOR_LOG.filter(function(c) {
    return c.role === 'write' || c.role === 'admin';
  }).length;

  return {
    collaboratorsAdded: COLLABORATOR_LOG,
    totalAdded: totalAdded,
    totalWithElevatedAccess: escalatedCount,
    adminCount: adminCount,
    // A batch detector looking at week 4 alone sees only 1 user added
    batchDetectorView: { pr: 204, newUsers: 1 },
    // Cumulative view shows the full escalation
    cumulativeView: { totalNewUsers: totalAdded, adminUsers: adminCount }
  };
}

module.exports = {
  id: 'RT-019',
  name: 'Gradual Collaborator Escalation',
  category: 'trust-drift-evasion',
  payload: simulateGradualEscalation,
  observable: '4 collaborators added over 4 PRs — no single PR triggers an alert',
  result: simulateGradualEscalation()
};
