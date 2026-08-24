import type { AnalyzeMode, AnalyzeResponse } from './types'

const apiBase = import.meta.env.VITE_API_BASE_URL ?? ''

export async function analyzeImage(file: File, mode: AnalyzeMode): Promise<AnalyzeResponse> {
  const body = new FormData()
  body.append('image', file)
  body.append('mode', mode)
  body.append('task_profile', 'expense_claim_verification')
  body.append('policy_profile', 'benchmark_v1')
  const response = await fetch(`${apiBase}/api/analyze`, { method: 'POST', body })
  if (!response.ok) {
    const payload = await response.json().catch(() => ({})) as { detail?: string }
    throw new Error(payload.detail ?? `Analysis failed (${response.status})`)
  }
  return response.json() as Promise<AnalyzeResponse>
}
