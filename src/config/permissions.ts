import { UserRole } from '../types'

export const permissions = {
  users: {
    list: [UserRole.ADMIN],
    create: [UserRole.ADMIN],
    delete: [UserRole.ADMIN],
    update: [UserRole.ADMIN, UserRole.USER],
  },
  dashboard: {
    view: [UserRole.ADMIN, UserRole.USER],
    adminPanel: [UserRole.ADMIN],
  },
  reports: {
    view: [UserRole.ADMIN],
    export: [UserRole.ADMIN],
  },
} as const

export type Resource = keyof typeof permissions
export type Action<T extends Resource> = keyof (typeof permissions)[T]
