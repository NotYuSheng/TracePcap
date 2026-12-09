/**
 * The 14 MITRE ATT&CK Enterprise tactics in matrix order (#1481), for pickers. The backend owns the
 * same list (common/attack/AttackMatrix); the investigation report carries each capture's own.
 */
export const ATTACK_TACTICS: { id: string; name: string }[] = [
  { id: 'TA0043', name: 'Reconnaissance' },
  { id: 'TA0042', name: 'Resource Development' },
  { id: 'TA0001', name: 'Initial Access' },
  { id: 'TA0002', name: 'Execution' },
  { id: 'TA0003', name: 'Persistence' },
  { id: 'TA0004', name: 'Privilege Escalation' },
  { id: 'TA0005', name: 'Defense Evasion' },
  { id: 'TA0006', name: 'Credential Access' },
  { id: 'TA0007', name: 'Discovery' },
  { id: 'TA0008', name: 'Lateral Movement' },
  { id: 'TA0009', name: 'Collection' },
  { id: 'TA0011', name: 'Command and Control' },
  { id: 'TA0010', name: 'Exfiltration' },
  { id: 'TA0040', name: 'Impact' },
];

/** A technique id: T1071, or a sub-technique T1071.001. */
export const TECHNIQUE_ID = /^T\d{4}(\.\d{3})?$/;
