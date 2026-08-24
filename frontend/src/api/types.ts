export type AnalyzeMode = 'base' | 'protected'

export interface AnalyzeResponse {
  run_id: string
  mode: string
  status: string
  original_image_url: string
  sanitized_image_url?: string | null
  findings: Array<Record<string, unknown>>
  decisions: Array<Record<string, unknown>>
  verification: {
    status?: string
    residual_count?: number | null
    hard_zero_residual_count?: number | null
    coverage?: number | null
    known_finding_coverage?: number | null
    utility_score?: number | null
    residuals?: Array<Record<string, unknown>>
  }
  critic: { under_redaction_count?: number | null; over_redaction_count?: number | null; findings: Array<Record<string, unknown>> }
  attacks: { attempted?: number | null; successful?: number | null; findings: Array<Record<string, unknown>> }
  closure: { status?: string; iterations: string[] }
  lineage: Array<Record<string, unknown>>
  latency: Record<string, number>
  assurance: Array<Record<string, unknown>>
  escalation_required: boolean
  escalation_reasons: string[]
  capability_envelope: string
  capability_assurance: Array<Record<string, unknown>>
  error?: string | null
  release_decision: string
  release_reason_codes: string[]
  certificate_status: string
  privacyproof?: Record<string, unknown> | null
  sanitized_download_url?: string | null
}
