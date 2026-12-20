import type { Mode, Platform } from './mock'

export type Locale = 'en' | 'zh-CN'

export type MessageCode =
  | 'invalid_update_file'
  | 'missing_payload'
  | 'finishing'
  | 'already_running'
  | 'prompt_elevation'
  | 'preparing_update'
  | 'macos_update_failed'
  | 'windows_failed'
  | 'configuration_preflight_failed'
  | 'cancelled'
  | 'closing_current_keep_service'
  | 'closing_current'
  | 'applying_changes'
  | 'uninstall_restart_required'
  | 'uninstall_done'
  | 'ready'
  | 'installed_options_incomplete'
  | 'restart_before_continuing'
  | 'preparing_files'
  | 'prepared'
  | 'verifying'
  | 'rolling_back'
  | 'recovery_required'
  | 'finishing_setup'
  | 'macos_update_cancelled'
  | 'verifying_update_files'
  | 'staging_new_version'
  | 'inspecting_new_version'
  | 'pausing_network_service'
  | 'updating_network_extension'
  | 'approval_required'
  | 'restart_to_finish_update'
  | 'rollback_failed'
  | 'update_failed_restored'
  | 'restoring_network_service'
  | 'updated_service_restore_failed'
  | 'opening_app'
  | 'updated_done'

export function parseExplicitLocale(value: string | null | undefined): Locale | null {
  if (!value) return null
  const normalized = value.trim().toLowerCase()
  if (normalized === 'en' || normalized.startsWith('en-') || normalized.startsWith('en_')) return 'en'
  if (normalized === 'zh' || normalized.startsWith('zh-') || normalized.startsWith('zh_')) return 'zh-CN'
  return null
}

export function resolveSystemLocale(languages?: readonly string[]): Locale {
  const candidates = languages?.length
    ? languages
    : typeof navigator !== 'undefined'
      ? (navigator.languages?.length ? navigator.languages : [navigator.language])
      : []
  for (const tag of candidates) {
    const matched = parseExplicitLocale(tag)
    if (matched) return matched
  }
  return 'en'
}

export function resolveInitialLocale(search: string, languages?: readonly string[]): Locale {
  const override = parseExplicitLocale(new URLSearchParams(search).get('lang'))
  return override ?? resolveSystemLocale(languages)
}

interface Copy {
  brandSubtitle: Record<Mode, string>
  windowTitle: Record<Mode, string>
  platformLabels: Record<Platform, string>
  versionLabel: (version: string) => string
  closeDialog: string
  minimizeWindow: string
  closeWindow: string
  stages: Record<Mode, readonly [string, string, string]>
  runningHeadings: Record<Mode, readonly [string, string, string]>
  headings: {
    ready: Record<Mode, string>
    rollingBack: string
    error: Record<Mode, string>
    done: Record<Mode, string>
    restartRequired: Record<Mode, string>
    approvalRequired: string
  }
  descriptions: {
    ready: Record<Mode, string>
    cancelled: Record<Mode, string>
    running: Record<Mode, readonly [string, string, string]>
    rollingBack: string
    error: string
    done: Record<Mode, string>
  }
  progressAria: Record<Mode, string>
  actionAria: Record<Mode, string>
  stepsAria: Record<Mode, string>
  actions: {
    start: Record<Mode, string>
    retry: Record<Mode, string>
    running: Record<Mode, string>
    rollingBack: string
    done: string
    options: Record<Mode, string>
    cancel: Record<Mode, string>
  }
  details: {
    finishing: string
    restoring: string
  }
  footer: {
    keepSettings: string
    install: string
    done: string
  }
  options: {
    title: Record<Mode, string>
    locationLabel: string
    locationHelpInstall: string
    locationHelpUpdate: string
    locationHelpInvalid: string
    desktopShortcut: string
    launchAtLogin: string
    save: string
  }
  cancelDialog: {
    title: Record<Mode, string>
    body: string
    confirm: Record<Mode, string>
    keepGoing: Record<Mode, string>
  }
  windowErrors: {
    prepareFailed: Record<Mode, string>
    controlFailed: string
    closeFailed: string
    minimizeFailed: string
    startFailed: Record<Mode, string>
    preparingStart: Record<Mode, string>
  }
  preview: {
    aria: string
    label: string
    modeAria: string
    platformAria: string
    languageAria: string
    install: string
    update: string
    switchLight: string
    switchDark: string
    restart: string
    caption: string
    simulateError: string
    closedTitle: string
    closedBody: string
  }
  nativeMessages: Record<MessageCode, (mode: Mode, version?: string) => string>
}

const en: Copy = {
  brandSubtitle: { install: 'Install', update: 'Update', uninstall: 'Uninstall' },
  windowTitle: { install: 'Cage Installer', update: 'Cage Updater', uninstall: 'Uninstall Cage' },
  platformLabels: { windows: 'Windows · 64-bit', macos: 'macOS', linux: 'Linux · 64-bit' },
  versionLabel: (version) => `Version ${version}`,
  closeDialog: 'Close dialog',
  minimizeWindow: 'Minimize',
  closeWindow: 'Close window',
  stages: {
    install: ['Prepare', 'Install app', 'Finish setup'],
    update: ['Prepare', 'Update app', 'Restore settings'],
    uninstall: ['Prepare', 'Remove app', 'Clean up'],
  },
  runningHeadings: {
    install: ['Preparing installation…', 'Installing Cage…', 'Finishing setup…'],
    update: ['Preparing update…', 'Updating Cage…', 'Restoring settings…'],
    uninstall: ['Preparing uninstallation…', 'Removing Cage…', 'Cleaning up…'],
  },
  headings: {
    ready: { install: 'Install Cage', update: 'Update Cage', uninstall: 'Uninstall Cage' },
    rollingBack: 'Reverting changes…',
    error: {
      install: 'Installation failed',
      update: 'Update failed',
      uninstall: 'Uninstallation failed',
    },
    done: {
      install: 'Cage is installed',
      update: 'Cage is up to date',
      uninstall: 'Cage is uninstalled',
    },
    restartRequired: {
      install: 'Restart to finish installing',
      update: 'Restart to finish updating',
      uninstall: 'Restart to finish cleanup',
    },
    approvalRequired: 'Network extension approval required',
  },
  descriptions: {
    ready: {
      install: 'Ready to install on this device.',
      update: 'Your profiles and preferences will be kept.',
      uninstall: 'The app and network service will be removed. Your settings will be kept.',
    },
    cancelled: {
      install: 'Installation cancelled. You can start again anytime.',
      update: 'Update cancelled. You can start again anytime.',
      uninstall: 'Uninstallation cancelled. You can start again anytime.',
    },
    running: {
      install: ['Preparing installation files…', 'Keep this window open.', 'Finishing the final steps…'],
      update: ['Preparing update files…', 'Keep this window open.', 'Restoring your existing settings…'],
      uninstall: ['Preparing removal…', 'Keep this window open.', 'Finishing cleanup…'],
    },
    rollingBack: 'Please wait a moment before trying again.',
    error: 'The operation could not be completed. Try again.',
    done: {
      install: 'Ready to use.',
      update: 'Updated to the latest version with your settings kept.',
      uninstall: 'Removed from this device with your settings kept.',
    },
  },
  progressAria: {
    install: 'Installation progress',
    update: 'Update progress',
    uninstall: 'Uninstallation progress',
  },
  actionAria: {
    install: 'Install action',
    update: 'Update action',
    uninstall: 'Uninstall action',
  },
  stepsAria: {
    install: 'Installation steps',
    update: 'Update steps',
    uninstall: 'Uninstallation steps',
  },
  actions: {
    start: { install: 'Install', update: 'Update', uninstall: 'Uninstall' },
    retry: { install: 'Retry', update: 'Retry', uninstall: 'Retry' },
    running: { install: 'Installing', update: 'Updating', uninstall: 'Uninstalling' },
    rollingBack: 'Reverting',
    done: 'Done',
    options: { install: 'Install options', update: 'Update options', uninstall: 'Options' },
    cancel: { install: 'Cancel install', update: 'Cancel update', uninstall: 'Cancel uninstall' },
  },
  details: {
    finishing: 'Finishing up, please wait…',
    restoring: 'Restoring, please wait…',
  },
  footer: {
    keepSettings: 'Profiles and preferences are kept',
    install: 'Takes only a moment',
    done: 'Ready to launch Cage',
  },
  options: {
    title: { install: 'Install Options', update: 'Update Options', uninstall: 'Options' },
    locationLabel: 'Install location',
    locationHelpInstall: 'Cage will be installed in this folder.',
    locationHelpUpdate: 'Updates keep the current install location.',
    locationHelpInvalid: 'Enter a full directory path.',
    desktopShortcut: 'Create desktop shortcut',
    launchAtLogin: 'Launch Cage at login',
    save: 'Save',
  },
  cancelDialog: {
    title: {
      install: 'Cancel installation?',
      update: 'Cancel update?',
      uninstall: 'Cancel uninstallation?',
    },
    body: 'Changes from this run will be reverted. You can start again later.',
    confirm: {
      install: 'Cancel install',
      update: 'Cancel update',
      uninstall: 'Cancel uninstall',
    },
    keepGoing: {
      install: 'Keep installing',
      update: 'Keep updating',
      uninstall: 'Keep uninstalling',
    },
  },
  windowErrors: {
    prepareFailed: {
      install: 'Unable to prepare installation. Reopen the installer.',
      update: 'Unable to prepare update. Reopen the updater.',
      uninstall: 'Unable to prepare uninstallation. Reopen the installer.',
    },
    controlFailed: 'Unable to update window state. Try again.',
    closeFailed: 'Unable to close the window. Try again.',
    minimizeFailed: 'Unable to minimize the window. Try again.',
    startFailed: {
      install: 'Unable to start installation. Try again.',
      update: 'Unable to start update. Try again.',
      uninstall: 'Unable to start uninstallation. Try again.',
    },
    preparingStart: {
      install: 'Preparing installation…',
      update: 'Preparing update…',
      uninstall: 'Preparing uninstallation…',
    },
  },
  preview: {
    aria: 'Interactive preview controls',
    label: 'Preview',
    modeAria: 'Preview mode',
    platformAria: 'Preview platform',
    languageAria: 'Preview language',
    install: 'Install',
    update: 'Update',
    switchLight: 'Switch to light mode',
    switchDark: 'Switch to dark mode',
    restart: 'Restart preview',
    caption: 'Simulation only. No system changes are made.',
    simulateError: 'Simulate error',
    closedTitle: 'Preview closed',
    closedBody: 'During a real run, this closes the installer window.',
  },
  nativeMessages: {
    invalid_update_file: () => 'Invalid update files. Download the update again in Cage.',
    missing_payload: () => 'This installer does not include application files. Download the full installer again.',
    finishing: (mode) => mode === 'uninstall'
      ? 'Finishing uninstallation, please wait.'
      : mode === 'update'
        ? 'Finishing update, please wait.'
        : 'Finishing installation, please wait.',
    already_running: (mode) => mode === 'uninstall'
      ? 'An uninstallation is already in progress.'
      : mode === 'update'
        ? 'An update is already in progress.'
        : 'An installation is already in progress.',
    prompt_elevation: () => 'Approve the system prompt to continue.',
    preparing_update: () => 'Preparing update…',
    macos_update_failed: () => 'Update could not be completed. Try again in Cage.',
    configuration_preflight_failed: () => 'The new version could not validate your saved configuration. The current service was left unchanged. Check your settings and subscriptions before retrying.',
    windows_failed: (mode) => mode === 'uninstall'
      ? 'Uninstallation could not be completed. Run the installer again to recover or retry.'
      : mode === 'update'
        ? 'Update could not be completed. Run the installer again to recover or retry.'
        : 'Installation could not be completed. Run the installer again to recover or retry.',
    cancelled: (mode) => en.descriptions.cancelled[mode],
    closing_current_keep_service: () => 'Closing the current version. The network service will keep running.',
    closing_current: () => 'Closing the current version.',
    applying_changes: (mode) => mode === 'uninstall'
      ? 'Removing Cage. Keep this window open.'
      : mode === 'update'
        ? 'Updating Cage. Keep this window open.'
        : 'Installing Cage. Keep this window open.',
    uninstall_restart_required: () => 'Uninstallation complete. Restart your computer to remove remaining files. Your settings were kept.',
    uninstall_done: () => 'Cage has been uninstalled. Your settings were kept.',
    ready: () => 'Cage is ready to use.',
    installed_options_incomplete: () => 'Cage was installed, but shortcuts or launch-at-login could not be configured.',
    restart_before_continuing: () => 'Restart your computer before continuing.',
    preparing_files: () => 'Preparing application files.',
    prepared: () => 'Ready to apply changes.',
    verifying: () => 'Checking application and network service.',
    rolling_back: () => 'Restoring previous version.',
    recovery_required: () => 'Recovery is not complete. Run the installer again.',
    finishing_setup: () => 'Finishing setup.',
    macos_update_cancelled: () => 'Update cancelled. You can keep using the current version.',
    verifying_update_files: () => 'Verifying update files.',
    staging_new_version: () => 'Preparing new version.',
    inspecting_new_version: () => 'Checking new version.',
    pausing_network_service: () => 'Pausing network service.',
    updating_network_extension: () => 'Updating network extension.',
    approval_required: () => 'Allow Cage’s network extension in System Settings to finish updating.',
    restart_to_finish_update: () => 'Restart your Mac to finish updating.',
    rollback_failed: () => 'Could not restore the previous version. Download and install Cage again.',
    update_failed_restored: () => 'Update could not be completed. The previous version has been restored.',
    restoring_network_service: () => 'Restoring network service.',
    updated_service_restore_failed: (_mode, version) => `Updated to ${version ?? ''}, but the network service could not restart automatically. Turn on the proxy again in Cage.`,
    opening_app: () => 'Opening Cage.',
    updated_done: (_mode, version) => `Cage has been updated to ${version ?? ''}.`,
  },
}

const zhCN: Copy = {
  brandSubtitle: { install: '安装', update: '更新', uninstall: '卸载' },
  windowTitle: { install: 'Cage 安装', update: 'Cage 更新', uninstall: '卸载 Cage' },
  platformLabels: { windows: 'Windows · 64 位', macos: 'macOS', linux: 'Linux · 64 位' },
  versionLabel: (version) => `版本 ${version}`,
  closeDialog: '关闭对话框',
  minimizeWindow: '最小化',
  closeWindow: '关闭窗口',
  stages: {
    install: ['准备安装', '安装应用', '完成设置'],
    update: ['准备更新', '更新应用', '恢复设置'],
    uninstall: ['准备卸载', '移除应用', '完成清理'],
  },
  runningHeadings: {
    install: ['正在准备安装…', '正在安装应用…', '正在完成设置…'],
    update: ['正在准备更新…', '正在更新应用…', '正在恢复设置…'],
    uninstall: ['正在准备卸载…', '正在移除应用…', '正在完成清理…'],
  },
  headings: {
    ready: { install: '安装 Cage', update: '更新 Cage', uninstall: '卸载 Cage' },
    rollingBack: '正在撤销更改…',
    error: { install: '安装未完成', update: '更新未完成', uninstall: '卸载未完成' },
    done: { install: '安装已完成', update: '已是最新版本', uninstall: '卸载已完成' },
    restartRequired: {
      install: '重启后完成安装',
      update: '重启后完成更新',
      uninstall: '重启后完成清理',
    },
    approvalRequired: '需要批准网络扩展',
  },
  descriptions: {
    ready: {
      install: '准备安装到此设备。',
      update: '原有配置与偏好将保留。',
      uninstall: '将移除应用和网络服务，你的配置与偏好会保留。',
    },
    cancelled: {
      install: '安装已取消，可以随时重新开始。',
      update: '更新已取消，可以随时重新开始。',
      uninstall: '卸载已取消，可以随时重新开始。',
    },
    running: {
      install: ['正在准备安装文件…', '请保持窗口打开。', '正在完成最后设置…'],
      update: ['正在准备更新文件…', '请保持窗口打开。', '正在恢复原有设置…'],
      uninstall: ['正在准备移除…', '请保持窗口打开。', '正在完成清理…'],
    },
    rollingBack: '请稍候，完成后可重新开始。',
    error: '暂时无法完成，请重试。',
    done: {
      install: '随时可以开始使用。',
      update: '已更新到最新版本，原有设置已保留。',
      uninstall: '已从此设备移除，原有设置已保留。',
    },
  },
  progressAria: { install: '安装进度', update: '更新进度', uninstall: '卸载进度' },
  actionAria: { install: '安装操作', update: '更新操作', uninstall: '卸载操作' },
  stepsAria: { install: '安装步骤', update: '更新步骤', uninstall: '卸载步骤' },
  actions: {
    start: { install: '立即安装', update: '立即更新', uninstall: '立即卸载' },
    retry: { install: '重试安装', update: '重试更新', uninstall: '重试卸载' },
    running: { install: '正在安装', update: '正在更新', uninstall: '正在卸载' },
    rollingBack: '正在撤销',
    done: '完成',
    options: { install: '安装选项', update: '更新选项', uninstall: '选项' },
    cancel: { install: '取消安装', update: '取消更新', uninstall: '取消卸载' },
  },
  details: {
    finishing: '正在完成，请稍候…',
    restoring: '正在恢复，请稍候…',
  },
  footer: {
    keepSettings: '保留你的配置与偏好',
    install: '片刻即可完成',
    done: '现在可以打开 Cage',
  },
  options: {
    title: { install: '安装选项', update: '更新选项', uninstall: '选项' },
    locationLabel: '安装位置',
    locationHelpInstall: '应用将安装到此文件夹。',
    locationHelpUpdate: '更新会保留当前安装位置。',
    locationHelpInvalid: '请输入完整的安装路径。',
    desktopShortcut: '创建桌面快捷方式',
    launchAtLogin: '登录后启动 Cage',
    save: '保存',
  },
  cancelDialog: {
    title: { install: '取消安装？', update: '取消更新？', uninstall: '取消卸载？' },
    body: '本次更改将被撤销，你可以稍后重新开始。',
    confirm: { install: '确认取消', update: '确认取消', uninstall: '确认取消' },
    keepGoing: { install: '继续安装', update: '继续更新', uninstall: '继续卸载' },
  },
  windowErrors: {
    prepareFailed: {
      install: '暂时无法准备安装，请重新打开安装程序。',
      update: '暂时无法准备更新，请重新打开更新程序。',
      uninstall: '暂时无法准备卸载，请重新打开安装程序。',
    },
    controlFailed: '暂时无法操作窗口，请重试。',
    closeFailed: '暂时无法关闭窗口，请重试。',
    minimizeFailed: '暂时无法最小化窗口，请重试。',
    startFailed: {
      install: '未能开始安装，请重试。',
      update: '未能开始更新，请重试。',
      uninstall: '未能开始卸载，请重试。',
    },
    preparingStart: {
      install: '正在准备安装…',
      update: '正在准备更新…',
      uninstall: '正在准备卸载…',
    },
  },
  preview: {
    aria: '交互预览选项',
    label: '预览',
    modeAria: '预览模式',
    platformAria: '预览平台',
    languageAria: '预览语言',
    install: '安装',
    update: '更新',
    switchLight: '切换浅色',
    switchDark: '切换深色',
    restart: '重新预览',
    caption: '仅模拟流程，不会更改系统。',
    simulateError: '模拟失败',
    closedTitle: '预览已结束',
    closedBody: '实际运行时，这里会关闭窗口。',
  },
  nativeMessages: {
    invalid_update_file: () => '更新文件无效，请在 Cage 中重新下载。',
    missing_payload: () => '此安装包未包含应用文件，请重新下载完整安装包。',
    finishing: (mode) => mode === 'uninstall'
      ? '正在完成卸载，请稍候。'
      : mode === 'update'
        ? '正在完成更新，请稍候。'
        : '正在完成安装，请稍候。',
    already_running: (mode) => mode === 'uninstall'
      ? '已有卸载任务正在进行。'
      : mode === 'update'
        ? '已有更新任务正在进行。'
        : '已有安装任务正在进行。',
    prompt_elevation: () => '请在系统提示中允许继续。',
    preparing_update: () => '正在准备更新…',
    macos_update_failed: () => '未能完成更新，请在 Cage 中重试。',
    configuration_preflight_failed: () => '新版本未能通过现有配置检查，当前服务未受影响。请检查配置和订阅后重试。',
    windows_failed: (mode) => mode === 'uninstall'
      ? '未能完成卸载，请重新运行安装程序继续恢复或重试。'
      : mode === 'update'
        ? '未能完成更新，请重新运行安装程序继续恢复或重试。'
        : '未能完成安装，请重新运行安装程序继续恢复或重试。',
    cancelled: (mode) => zhCN.descriptions.cancelled[mode],
    closing_current_keep_service: () => '正在退出当前版本，网络服务保持运行。',
    closing_current: () => '正在退出当前版本。',
    applying_changes: (mode) => mode === 'uninstall'
      ? '正在移除应用，请保持窗口打开。'
      : mode === 'update'
        ? '正在更新应用，请保持窗口打开。'
        : '正在安装应用，请保持窗口打开。',
    uninstall_restart_required: () => '卸载已完成，重启电脑后将清理剩余文件。你的设置已保留。',
    uninstall_done: () => 'Cage 已卸载，你的设置已保留。',
    ready: () => 'Cage 已准备就绪。',
    installed_options_incomplete: () => '应用已安装，快捷方式或登录启动设置未完成。',
    restart_before_continuing: () => '需要先重启电脑，再继续操作。',
    preparing_files: () => '正在准备应用文件。',
    prepared: () => '准备就绪。',
    verifying: () => '正在检查应用和网络服务。',
    rolling_back: () => '正在恢复原有版本。',
    recovery_required: () => '恢复尚未完成，请重新运行安装程序。',
    finishing_setup: () => '正在完成设置。',
    macos_update_cancelled: () => '更新已取消，当前版本可以继续使用。',
    verifying_update_files: () => '正在校验更新文件。',
    staging_new_version: () => '正在准备新版本。',
    inspecting_new_version: () => '正在检查新版本。',
    pausing_network_service: () => '正在暂停网络服务。',
    updating_network_extension: () => '正在更新网络扩展。',
    approval_required: () => '请在系统设置中允许 Cage 的网络扩展，以完成更新。',
    restart_to_finish_update: () => '重启电脑后完成更新。',
    rollback_failed: () => '未能恢复原有版本，请重新下载并安装 Cage。',
    update_failed_restored: () => '未能完成更新，原有版本已恢复。',
    restoring_network_service: () => '正在恢复网络服务。',
    updated_service_restore_failed: (_mode, version) => `已更新到 ${version ?? ''}，网络服务未能自动恢复，请在 Cage 中重新开启代理。`,
    opening_app: () => '正在打开 Cage。',
    updated_done: (_mode, version) => `Cage 已更新到 ${version ?? ''}。`,
  },
}

const catalogs: Record<Locale, Copy> = { en, 'zh-CN': zhCN }

export function copyFor(locale: Locale): Copy {
  return catalogs[locale]
}

export function isMessageCode(value: string | undefined): value is MessageCode {
  return Boolean(value && Object.prototype.hasOwnProperty.call(en.nativeMessages, value))
}

export function formatNativeMessage(
  copy: Copy,
  mode: Mode,
  code?: string,
  version?: string,
  fallback?: string,
): string {
  if (isMessageCode(code)) return copy.nativeMessages[code](mode, version)
  return fallback ?? ''
}
