import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, ChevronsUpDown, FileStack, Lock, SlidersHorizontal } from 'lucide-react'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { activeProfile, isReadOnlyProfile, type LocalProfile, type LocalProfiles } from '@/lib/profiles'

interface ProfileSwitcherProps {
  profiles?: LocalProfiles
  disabled?: boolean
  collapsed?: boolean
  onSelect: (profile: LocalProfile) => Promise<string | null>
  onManage: () => void
}

export function ProfileSwitcher({
  profiles,
  disabled = false,
  collapsed = false,
  onSelect,
  onManage,
}: ProfileSwitcherProps) {
  const { t } = useTranslation(['shell', 'common'])
  const [switchingId, setSwitchingId] = useState<string | null>(null)
  const [error, setError] = useState('')
  const current = activeProfile(profiles)

  if (!profiles || profiles.profiles.length === 0 || !current) return null

  const readOnly = isReadOnlyProfile(current)
  const pendingUpload = current.sync?.access.pendingUploadRevision !== undefined

  const handleSelect = async (profile: LocalProfile) => {
    if (disabled || switchingId || profile.id === current.id) return
    setError('')
    setSwitchingId(profile.id)
    try {
      const problem = await onSelect(profile)
      if (problem) setError(problem)
    } finally {
      setSwitchingId(null)
    }
  }

  return (
    <>
      <DropdownMenu onOpenChange={(open) => { if (open) setError('') }}>
        <DropdownMenuTrigger
          disabled={disabled || switchingId !== null}
          aria-label={t('profileSwitcher.triggerAria', { name: current.name })}
          title={current.name}
          className={`group flex h-8 cursor-pointer items-center gap-2 rounded-lg text-[13px] outline-none transition-colors hover:bg-foreground/5 focus-visible:ring-1 focus-visible:ring-brand disabled:cursor-not-allowed disabled:opacity-60 data-popup-open:bg-foreground/5 ${
            collapsed ? 'w-9 justify-center' : 'w-full min-w-0 px-2'
          }`}
        >
          <span className="relative grid size-5 shrink-0 place-items-center rounded-md bg-foreground/[0.06] text-muted-foreground group-hover:text-foreground">
            <FileStack className="size-3.5" />
            {(readOnly || pendingUpload) && (
              <span
                className={`absolute -top-0.5 -right-0.5 size-1.5 rounded-full ${
                  readOnly ? 'bg-amber-500' : 'bg-brand'
                }`}
                aria-hidden="true"
              />
            )}
          </span>
          {!collapsed && (
            <>
              <span className="min-w-0 flex-1 truncate text-left text-xs font-medium text-foreground/90">
                {current.name}
              </span>
              {readOnly && <Lock className="size-3 shrink-0 text-amber-600 dark:text-amber-400" aria-label={t('common:labels.readOnly')} />}
              <ChevronsUpDown className="size-3.5 shrink-0 text-muted-foreground" />
            </>
          )}
        </DropdownMenuTrigger>
        <DropdownMenuContent className="min-w-48 max-w-72">
          {profiles.profiles.map((profile) => {
            const isActive = profile.id === current.id
            const itemReadOnly = isReadOnlyProfile(profile)
            return (
              <DropdownMenuItem
                key={profile.id}
                className="gap-2 px-2 py-1.5"
                disabled={switchingId !== null}
                onClick={() => void handleSelect(profile)}
              >
                <FileStack className="text-muted-foreground" />
                <span className="min-w-0 flex-1 truncate">{profile.name}</span>
                {itemReadOnly && <Lock className="size-3 shrink-0 text-muted-foreground" aria-label={t('common:labels.readOnly')} />}
                {isActive && <Check aria-label={t('profileSwitcher.currentAria')} />}
              </DropdownMenuItem>
            )
          })}
          <DropdownMenuSeparator />
          <DropdownMenuItem className="gap-2 px-2 py-1.5" onClick={onManage}>
            <SlidersHorizontal className="text-muted-foreground" />
            {t('profileSwitcher.manage')}
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {error && !collapsed && (
        <p role="alert" className="px-2 pt-1 text-[11px] text-destructive">
          {error}
        </p>
      )}
    </>
  )
}
