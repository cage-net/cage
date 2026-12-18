import type { LinkFeedback } from '@/types'
import { i18n } from './i18n'

const TARGET_STATES = new Set(['unknown', 'associated', 'connected', 'sent', 'replied', 'failed'])
const STAGES = new Set(['policy', 'route', 'resolve', 'connect', 'associate', 'send', 'receive', 'transfer'])

export function linkFeedback(link: LinkFeedback) {
  const targetState = TARGET_STATES.has(link.serverTarget) ? link.serverTarget : 'unknown'
  const stageKey = link.targetError && STAGES.has(link.targetError.stage) ? link.targetError.stage : 'default'
  return {
    clientServer: i18n.t(
      link.clientServer === 'connected'
        ? 'connections:linkFeedback.clientServer.connected'
        : link.clientServer === 'failed'
          ? 'connections:linkFeedback.clientServer.failed'
          : 'connections:linkFeedback.clientServer.connecting',
    ),
    accepted: i18n.t(link.requestAccepted ? 'connections:linkFeedback.accepted.yes' : 'connections:linkFeedback.accepted.no'),
    serverTarget: i18n.t(`connections:linkFeedback.targetStates.${targetState}` as never) as string,
    targetError: link.targetError
      ? i18n.t('connections:linkFeedback.targetError', {
          stage: i18n.t(`connections:linkFeedback.stages.${stageKey}` as never) as string,
          message: link.targetError.message,
        })
      : undefined,
    transportError: link.transportError,
  }
}
