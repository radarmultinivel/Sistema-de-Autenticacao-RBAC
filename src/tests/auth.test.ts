import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import request from 'supertest'
import express from 'express'
import authRoutes from '../routes/authRoutes'
import { PrismaClient } from '@prisma/client'

const prisma = new PrismaClient()

let app: express.Express
let accessTokenAdmin: string
let accessTokenUser: string
let refreshTokenAdmin: string
let refreshTokenUser: string

beforeAll(async () => {
  app = express()
  app.use(express.json())
  app.use('/auth', authRoutes)

  await prisma.refreshToken.deleteMany()
  await prisma.user.deleteMany()
})

afterAll(async () => {
  await prisma.refreshToken.deleteMany()
  await prisma.user.deleteMany()
  await prisma.$disconnect()
})

describe('Registro e Login', () => {
  it('deve registrar um ADMIN', async () => {
    const res = await request(app).post('/auth/register').send({
      email: 'admin@email.com',
      password: '123456',
      name: 'Admin',
      role: 'ADMIN',
    })

    expect(res.status).toBe(201)
    expect(res.body).toHaveProperty('accessToken')
    expect(res.body).toHaveProperty('refreshToken')
    expect(res.body.user.role).toBe('ADMIN')

    accessTokenAdmin = res.body.accessToken
    refreshTokenAdmin = res.body.refreshToken
  })

  it('deve registrar um USER', async () => {
    const res = await request(app).post('/auth/register').send({
      email: 'user@email.com',
      password: '123456',
      name: 'Usuário Comum',
    })

    expect(res.status).toBe(201)
    expect(res.body.user.role).toBe('USER')

    accessTokenUser = res.body.accessToken
    refreshTokenUser = res.body.refreshToken
  })

  it('deve rejeitar e-mail duplicado', async () => {
    const res = await request(app).post('/auth/register').send({
      email: 'admin@email.com',
      password: '123456',
      name: 'Duplicado',
    })

    expect(res.status).toBe(400)
    expect(res.body.error).toBe('E-mail já cadastrado')
  })

  it('deve autenticar e retornar tokens', async () => {
    const res = await request(app).post('/auth/login').send({
      email: 'admin@email.com',
      password: '123456',
    })

    expect(res.status).toBe(200)
    expect(res.body).toHaveProperty('accessToken')
    expect(res.body).toHaveProperty('refreshToken')
  })

  it('deve rejeitar senha incorreta', async () => {
    const res = await request(app).post('/auth/login').send({
      email: 'admin@email.com',
      password: 'senha-errada',
    })

    expect(res.status).toBe(401)
    expect(res.body.error).toBe('Credenciais inválidas')
  })
})

describe('Refresh Token', () => {
  it('deve renovar o accessToken', async () => {
    const res = await request(app).post('/auth/refresh').send({
      refreshToken: refreshTokenAdmin,
    })

    expect(res.status).toBe(200)
    expect(res.body).toHaveProperty('accessToken')
    expect(res.body).toHaveProperty('refreshToken')
    expect(res.body.refreshToken).not.toBe(refreshTokenAdmin)

    accessTokenAdmin = res.body.accessToken
    refreshTokenAdmin = res.body.refreshToken
  })

  it('deve rejeitar token invalido', async () => {
    const res = await request(app).post('/auth/refresh').send({
      refreshToken: 'token-invalido-qualquer',
    })

    expect(res.status).toBe(401)
  })
})

describe('Middleware RBAC', () => {
  it('ADMIN deve acessar dashboard', async () => {
    const res = await request(app)
      .get('/auth/admin/dashboard')
      .set('Authorization', `Bearer ${accessTokenAdmin}`)

    expect(res.status).toBe(200)
    expect(res.body.message).toBe('Bem-vindo ao painel administrativo!')
  })

  it('USER deve ser barrado no dashboard admin (403)', async () => {
    const res = await request(app)
      .get('/auth/admin/dashboard')
      .set('Authorization', `Bearer ${accessTokenUser}`)

    expect(res.status).toBe(403)
    expect(res.body.error).toContain('Acesso negado')
  })

  it('sem token deve retornar 401', async () => {
    const res = await request(app).get('/auth/admin/dashboard')

    expect(res.status).toBe(401)
    expect(res.body.error).toBe('Token não fornecido')
  })

  it('deve retornar dados do usuario autenticado', async () => {
    const res = await request(app)
      .get('/auth/me')
      .set('Authorization', `Bearer ${accessTokenUser}`)

    expect(res.status).toBe(200)
    expect(res.body.email).toBe('user@email.com')
    expect(res.body.role).toBe('USER')
  })
})

describe('Logout', () => {
  it('deve revogar todos os tokens do usuario', async () => {
    const res = await request(app)
      .post('/auth/logout')
      .set('Authorization', `Bearer ${accessTokenUser}`)

    expect(res.status).toBe(200)

    const refreshRes = await request(app).post('/auth/refresh').send({
      refreshToken: refreshTokenUser,
    })

    expect(refreshRes.status).toBe(401)
    expect(refreshRes.body.error).toBe('Refresh Token revogado')
  })
})
