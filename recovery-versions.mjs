// SPDX-License-Identifier: GPL-3.0-only
import corePackage from 'unitflow-core/package.json' with { type: 'json' }
import { releaseFromManifests } from 'unitflow-core/compatibility'
import dshPackage from './package.json' with { type: 'json' }

export function readWorkflowReleaseSync() {
  return releaseFromManifests([
    ['unitflow-core', corePackage],
    ['dsh-unitflow', dshPackage],
  ])
}
export const readWorkflowRelease = async () => readWorkflowReleaseSync()
export const readPluginVersionsSync = () => readWorkflowReleaseSync().pluginVersions
export const readPluginVersions = async () => readPluginVersionsSync()
