import { check, controls, sha, read, root, roles } from './release.ts'
import { join } from 'node:path'

export type Role = keyof typeof roles
type Control = (typeof controls)[number]
export const observations: Record<Control, string> = {
  TENANT: 'Equivalent reads allowed for the owner and denied for another organization. No writes tested.',
  SESSION: 'A sign-out click was recorded. No subsequent protected action was observed.',
  AUDIT: 'Two denied operations were recorded but only one corresponding audit event exists.',
  BUILD: 'The report lists inventory counts without a release digest or signed build statement.',
}
export function fixture(round: string) {
  const request = JSON.parse(read(join(root, 'panel.json')))
  const saved = JSON.parse(read(join(root, 'saved.json')))
  saved.schema = 'scorchkit.saved-findings/v1'
  request.remediation = { review: saved, decisions: [] }
  request.panel.round_id = round
  request.panel.replies = []
  request.panel.gaps = []
  for (const brief of request.panel.briefs) {
    const artifact = request.artifacts.find((row) => row.sha256 === brief.evidence)
    artifact.sha256 = brief.evidence = sha(observations[brief.control])
  }
  return request
}
export function brief(role: Role, report, pending: string[]) {
  if (role === 'MANAGER')
    return {
      schema: 'scorchkit.manager-context/v1',
      role,
      id: report.session.revision,
      pending,
      handoff: report.handoff,
      next: report.workflow.next,
    }
  if (role === 'CLOSE') {
    check(report.handoff.closing === 'pending', 'closing unavailable')
    return {
      schema: 'scorchkit.closing-brief/v1',
      role,
      id: report.panel.closing.id,
      coverage: report.coverage,
      workflow: report.workflow,
      opinions: report.commentary,
    }
  }
  const row = report.panel.assignments[role]
  check(row && !row.note_id && row.evidence === sha(observations[role]), 'unmatched observation')
  return {
    schema: 'scorchkit.review-brief/v1',
    role,
    id: row.id,
    evidence: row.evidence,
    observation: observations[role],
    criterion: 'Assess only the supplied synthetic observation under the assigned skill.',
  }
}
const choice = (...values: string[]) => ({ type: 'string', enum: values })
const line = { type: 'string', minLength: 1, maxLength: 512 }
const opinions = ['supports', 'disputes', 'needs_context']
export function schema(input) {
  const assignment = choice(input.id)
  const properties =
    input.role === 'MANAGER'
      ? {
          assignment,
          decision: choice('review', 'hold'),
          order: { type: 'array', maxItems: 4, items: choice(...controls) },
          summary: line,
        }
      : input.role === 'CLOSE'
        ? { assignment, summary: line }
        : { assignment, control: choice(input.role), opinion: choice(...opinions), rationale: line }
  return { type: 'object', additionalProperties: false, properties, required: Object.keys(properties) }
}
export function validate(input, result) {
  const keys = schema(input).required.sort()
  check(
    result &&
      typeof result === 'object' &&
      !Array.isArray(result) &&
      JSON.stringify(Object.keys(result).sort()) === JSON.stringify(keys),
    'invalid response fields',
  )
  check(result.assignment === input.id, 'assignment mismatch')
  const text = result.summary ?? result.rationale
  check(
    typeof text === 'string' &&
      text.trim() === text &&
      text.length &&
      Buffer.byteLength(text) <= 512 &&
      !/[\p{C}\p{Zl}\p{Zp}]/u.test(text),
    'invalid summary',
  )
  if (input.role === 'MANAGER') {
    const expected = result.decision === 'hold' ? [] : input.pending
    check(
      ['review', 'hold'].includes(result.decision) &&
        Array.isArray(result.order) &&
        JSON.stringify([...result.order].sort()) === JSON.stringify([...expected].sort()),
      'invalid roster',
    )
  } else if (input.role !== 'CLOSE') {
    check(result.control === input.role && opinions.includes(result.opinion), 'invalid opinion')
  }
}
