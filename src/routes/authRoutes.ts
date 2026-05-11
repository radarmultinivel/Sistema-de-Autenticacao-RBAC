import { Router, Request, Response } from 'express'
import {
  register,
  login,
  refreshAccessToken,
  logout,
  logoutToken,
} from '../services/authService'
import { authenticate, checkRole } from '../middlewares/authMiddleware'
import { AuthenticatedRequest, UserRole } from '../types'
import { permissions } from '../config/permissions'

const router = Router()

router.post('/register', async (req: Request, res: Response) => {
  try {
    const result = await register(req.body)
    res.status(201).json(result)
  } catch (error: any) {
    res.status(400).json({ error: error.message })
  }
})

router.post('/login', async (req: Request, res: Response) => {
  try {
    const result = await login(req.body)
    res.json(result)
  } catch (error: any) {
    res.status(401).json({ error: error.message })
  }
})

router.post('/refresh', async (req: Request, res: Response) => {
  try {
    const { refreshToken } = req.body
    if (!refreshToken) {
      res.status(400).json({ error: 'Refresh Token é obrigatório' })
      return
    }
    const result = await refreshAccessToken(refreshToken)
    res.json(result)
  } catch (error: any) {
    res.status(401).json({ error: error.message })
  }
})

router.post('/logout', authenticate, async (req: AuthenticatedRequest, res: Response) => {
  try {
    await logout(req.user!.sub)
    res.json({ message: 'Logout realizado com sucesso' })
  } catch (error: any) {
    res.status(500).json({ error: error.message })
  }
})

router.post('/logout/token', async (req: Request, res: Response) => {
  try {
    const { refreshToken } = req.body
    if (!refreshToken) {
      res.status(400).json({ error: 'Refresh Token é obrigatório' })
      return
    }
    await logoutToken(refreshToken)
    res.json({ message: 'Token revogado com sucesso' })
  } catch (error: any) {
    res.status(500).json({ error: error.message })
  }
})

router.get('/me', authenticate, async (req: AuthenticatedRequest, res: Response) => {
  res.json({
    id: req.user!.sub,
    email: req.user!.email,
    role: req.user!.role,
  })
})

router.get(
  '/admin/dashboard',
  authenticate,
  checkRole(permissions.dashboard.adminPanel),
  (_req: AuthenticatedRequest, res: Response) => {
    res.json({ message: 'Bem-vindo ao painel administrativo!' })
  }
)

router.get(
  '/admin/users',
  authenticate,
  checkRole(permissions.users.list),
  async (_req: AuthenticatedRequest, res: Response) => {
    const { PrismaClient } = await import('@prisma/client')
    const prisma = new PrismaClient()
    const users = await prisma.user.findMany({
      select: { id: true, email: true, name: true, role: true, createdAt: true },
    })
    res.json(users)
  }
)

export default router
