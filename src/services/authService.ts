import dotenv from 'dotenv'
dotenv.config()

import jwt, { SignOptions } from 'jsonwebtoken'
import argon2 from 'argon2'
import { v4 as uuidv4 } from 'uuid'
import { PrismaClient } from '@prisma/client'
import {
  TokenPayload,
  AuthResponse,
  RegisterInput,
  LoginInput,
  UserDTO,
  UserRole,
} from '../types'

const prisma = new PrismaClient()

const ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || 'fallback-access-secret'
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || 'fallback-refresh-secret'
const ACCESS_EXPIRES_IN = process.env.JWT_ACCESS_EXPIRES_IN || '15m'
const REFRESH_EXPIRES_IN = process.env.JWT_REFRESH_EXPIRES_IN || '7d'

function toUserDTO(user: {
  id: string
  email: string
  name: string
  role: string
  createdAt: Date
}): UserDTO {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role as UserRole,
    createdAt: user.createdAt,
  }
}

function generateAccessToken(payload: TokenPayload): string {
  return jwt.sign(payload, ACCESS_SECRET, {
    expiresIn: ACCESS_EXPIRES_IN as string,
  } as SignOptions)
}

function generateRefreshToken(payload: TokenPayload): string {
  return jwt.sign(payload, REFRESH_SECRET, {
    expiresIn: REFRESH_EXPIRES_IN as string,
  } as SignOptions)
}

export function verifyAccessToken(token: string): TokenPayload {
  return jwt.verify(token, ACCESS_SECRET) as TokenPayload
}

export function verifyRefreshToken(token: string): TokenPayload {
  return jwt.verify(token, REFRESH_SECRET) as TokenPayload
}

function parseExpiresIn(expiresIn: string): Date {
  const match = expiresIn.match(/^(\d+)([smhd])$/)
  if (!match) return new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)

  const value = parseInt(match[1], 10)
  const unit = match[2]

  const multipliers: Record<string, number> = {
    s: 1000,
    m: 60 * 1000,
    h: 60 * 60 * 1000,
    d: 24 * 60 * 60 * 1000,
  }

  return new Date(Date.now() + value * (multipliers[unit] || multipliers.d))
}

export async function register(input: RegisterInput): Promise<AuthResponse> {
  const existing = await prisma.user.findUnique({ where: { email: input.email } })
  if (existing) {
    throw new Error('E-mail já cadastrado')
  }

  const hashedPassword = await argon2.hash(input.password, {
    type: argon2.argon2id,
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1,
  })

  const user = await prisma.user.create({
    data: {
      email: input.email,
      password: hashedPassword,
      name: input.name,
      role: input.role || UserRole.USER,
    },
  })

  return generateAuthTokens(user)
}

export async function login(input: LoginInput): Promise<AuthResponse> {
  const user = await prisma.user.findUnique({ where: { email: input.email } })
  if (!user) {
    throw new Error('Credenciais inválidas')
  }

  const valid = await argon2.verify(user.password, input.password)
  if (!valid) {
    throw new Error('Credenciais inválidas')
  }

  return generateAuthTokens(user)
}

async function generateAuthTokens(user: {
  id: string
  email: string
  role: string
  name: string
  createdAt: Date
}): Promise<AuthResponse> {
  const payload: TokenPayload = {
    sub: user.id,
    email: user.email,
    role: user.role as UserRole,
    type: 'access',
  }

  const refreshPayload: TokenPayload & { jti: string } = {
    ...payload,
    type: 'refresh',
    jti: uuidv4(),
  }

  const accessToken = generateAccessToken(payload)
  const refreshTokenJwt = generateRefreshToken(refreshPayload)
  const expiresAt = parseExpiresIn(REFRESH_EXPIRES_IN)

  await prisma.refreshToken.create({
    data: {
      token: refreshTokenJwt,
      userId: user.id,
      expiresAt,
    },
  })

  return {
    accessToken,
    refreshToken: refreshTokenJwt,
    user: toUserDTO(user),
  }
}

export async function refreshAccessToken(refreshToken: string): Promise<AuthResponse> {
  let payload: TokenPayload
  try {
    payload = verifyRefreshToken(refreshToken)
  } catch {
    throw new Error('Refresh Token inválido ou expirado')
  }

  const storedToken = await prisma.refreshToken.findUnique({
    where: { token: refreshToken },
    include: { user: true },
  })

  if (!storedToken) {
    throw new Error('Refresh Token não encontrado')
  }

  if (storedToken.revoked) {
    throw new Error('Refresh Token revogado')
  }

  if (new Date() > storedToken.expiresAt) {
    throw new Error('Refresh Token expirado')
  }

  await prisma.refreshToken.update({
    where: { id: storedToken.id },
    data: { revoked: true },
  })

  return generateAuthTokens(storedToken.user)
}

export async function logout(userId: string): Promise<void> {
  await prisma.refreshToken.updateMany({
    where: { userId, revoked: false },
    data: { revoked: true },
  })
}

export async function logoutToken(refreshToken: string): Promise<void> {
  await prisma.refreshToken.update({
    where: { token: refreshToken },
    data: { revoked: true },
  })
}
