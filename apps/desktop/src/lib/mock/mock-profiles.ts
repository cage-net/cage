import type { LocalProfile, LocalProfiles, ProfileCommand } from '../profiles'
import { toEngineConfig } from '../settings'
import { mockSettings } from './mock-connections'

export const mockInitialProfiles = (): LocalProfiles => {
  const base = toEngineConfig(mockSettings())
  return {
    activeProfileId: 'mock-default',
    profiles: [
      {
        id: 'mock-default',
        name: 'Default',
        revision: 1,
        config: base,
      },
      {
        id: 'mock-work',
        name: 'Work Network',
        revision: 2,
        config: {
          ...base,
          rules: (base.rules ?? []).slice(0, 6),
        },
        sync: {
          target: { provider: 'gist', gistId: 'mock-work-gist' },
          access: { mode: 'readWrite', pendingUploadRevision: 2 },
        },
      },
      {
        id: 'mock-readonly',
        name: 'Team Shared',
        revision: 1,
        config: base,
        sync: {
          target: { provider: 'webDav', fileUrl: 'https://dav.example.com/team.json' },
          access: { mode: 'readOnly' },
        },
      },
    ],
  }
}

export function editMockProfile(currentSet: LocalProfiles, command: ProfileCommand): LocalProfiles {
  let nextSet: LocalProfiles = currentSet
  if (command.operation === 'activate') {
    const target = currentSet.profiles.find(({ id }) => id === command.id)
    if (!target) throw 'Profile not found'
    nextSet = { ...currentSet, activeProfileId: target.id }
  } else if (command.operation === 'create') {
    const created: LocalProfile = {
      id: `mock-${Date.now()}`,
      name: command.name.trim(),
      revision: 1,
      config: command.config,
    }
    nextSet = {
      activeProfileId: command.activate ? created.id : currentSet.activeProfileId,
      profiles: [...currentSet.profiles, created],
    }
  } else if (command.operation === 'duplicate') {
    const source = currentSet.profiles.find(({ id }) => id === command.id)
    if (!source) throw 'Profile not found'
    const created: LocalProfile = {
      id: `mock-${Date.now()}`,
      name: command.name.trim(),
      revision: 1,
      config: structuredClone(source.config),
    }
    nextSet = {
      activeProfileId: command.activate ? created.id : currentSet.activeProfileId,
      profiles: [...currentSet.profiles, created],
    }
  } else if (command.operation === 'rename') {
    nextSet = {
      ...currentSet,
      profiles: currentSet.profiles.map((p) => (p.id === command.id ? { ...p, name: command.name.trim() } : p)),
    }
  } else if (command.operation === 'delete') {
    if (currentSet.activeProfileId === command.id) throw 'Switch to another profile first'
    nextSet = {
      ...currentSet,
      profiles: currentSet.profiles.filter((p) => p.id !== command.id),
    }
  } else if (command.operation === 'unbind') {
    nextSet = {
      ...currentSet,
      profiles: currentSet.profiles.map((p) => (p.id === command.id ? { ...p, sync: undefined } : p)),
    }
  }
  return nextSet
}
