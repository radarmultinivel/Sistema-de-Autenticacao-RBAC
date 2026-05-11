import { Request } from 'express'

export enum UserRole {
  USER = 'USER',
  ADMIN = 'ADMIN',
}

export interface TokenPayload {
  sub: string
  email: string
  role: UserRole
  type: 'access' | 'refresh'
}

export interface UserDTO {
  id: string
  email: string
  name: string
  role: UserRole
  createdAt: Date
}

export interface AuthResponse {
  accessToken: string
  refreshToken: string
  user: UserDTO
}

export interface AuthenticatedRequest extends Request {
  user?: TokenPayload
}

export interface RegisterInput {
  email: string
  password: string
  name: string
  role?: UserRole
}

export interface LoginInput {
  email: string
  password: string
}
