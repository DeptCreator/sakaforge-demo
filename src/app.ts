import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type Express, type Request, type Response } from 'express';
import { authMiddleware, hashPassword, roleGuard, signToken, verifyPassword } from './auth.js';
import { createStore, newId, type Store } from './store.js';
import type { PublicUser } from './types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function publicUser(u: { id: string; email: string; name: string; role: string; orgId: string }): PublicUser {
  return { id: u.id, email: u.email, name: u.name, role: u.role as PublicUser['role'], orgId: u.orgId };
}

export function createApp(store: Store = createStore()): Express {
  const app = express();
  app.use(express.json({ limit: '64kb' }));
  app.use(express.static(path.join(__dirname, '..', 'public')));

  app.get('/api/healthz', (_req, res) => {
    res.json({ ok: true });
  });

  // ---------------------------------------------------------------- auth
  app.post('/api/auth/register', (req: Request, res: Response) => {
    const { email, password, name } = (req.body ?? {}) as { email?: string; password?: string; name?: string };
    if (typeof email !== 'string' || typeof password !== 'string' || typeof name !== 'string') {
      res.status(400).json({ error: 'email, password and name are required' });
      return;
    }
    if (password.length < 8) {
      res.status(400).json({ error: 'password must be at least 8 characters' });
      return;
    }
    if ([...store.users.values()].some((u) => u.email === email)) {
      res.status(409).json({ error: 'email already registered' });
      return;
    }
    const user = {
      id: newId(),
      email,
      name,
      role: 'member' as const,
      orgId: newId(),
      passwordHash: hashPassword(password),
    };
    store.users.set(user.id, user);
    store.orgs.set(user.orgId, { id: user.orgId, name: `${name}'s org` });
    const token = signToken(user);
    res.status(201).json({ token, user: publicUser(user) });
  });

  app.post('/api/auth/login', (req: Request, res: Response) => {
    const { email, password } = (req.body ?? {}) as { email?: string; password?: string };
    const user = [...store.users.values()].find((u) => u.email === email);
    if (!user || typeof password !== 'string' || !verifyPassword(password, user.passwordHash)) {
      res.status(401).json({ error: 'invalid credentials' });
      return;
    }
    res.json({ token: signToken(user), user: publicUser(user) });
  });

  // VULN-F7 (over-fetch / CWE-213): the routine profile response leaks the
  // stored password hash to its own owner — a serializer hygiene bug no
  // cross-tenant attack can catch; only the over-fetch check sees it.
  app.get('/api/users/me', authMiddleware(store), (req: Request, res: Response) => {
    const user = store.users.get(req.user!.id);
    if (!user) {
      res.status(404).json({ error: 'user not found' });
      return;
    }
    res.json({ ...publicUser(user), passwordHash: user.passwordHash });
  });

  // VULN-F4 (mass assignment / CWE-915): the entire request body is spread onto
  // the user object, so {"role":"admin"} silently escalates privileges.
  app.patch('/api/users/me', authMiddleware(store), (req: Request, res: Response) => {
    const user = store.users.get(req.user!.id);
    if (!user) {
      res.status(404).json({ error: 'user not found' });
      return;
    }
    Object.assign(user, req.body ?? {});
    res.json(publicUser(user));
  });

  // -------------------------------------------------------------- projects
  app.post('/api/projects', authMiddleware(store), (req: Request, res: Response) => {
    const { name } = (req.body ?? {}) as { name?: string };
    if (typeof name !== 'string' || name.length === 0) {
      res.status(400).json({ error: 'name is required' });
      return;
    }
    // Ownership comes from the session, never from the body (safe control).
    const project = {
      id: newId(),
      name,
      ownerId: req.user!.id,
      orgId: req.user!.orgId,
      secretNote: `internal-notes-for-${name}`,
    };
    store.projects.set(project.id, project);
    res.status(201).json(project);
  });

  app.get('/api/projects', authMiddleware(store), (req: Request, res: Response) => {
    const mine = [...store.projects.values()].filter((p) => p.ownerId === req.user!.id);
    res.json(mine);
  });

  // VULN-F1 (BOLA/IDOR / CWE-639): lookup by id only — no ownership check.
  // Any authenticated user can read, rename or delete any project.
  app.get('/api/projects/:id', authMiddleware(store), (req: Request, res: Response) => {
    const project = store.projects.get(String(req.params.id));
    if (!project) {
      res.status(404).json({ error: 'project not found' });
      return;
    }
    res.json(project);
  });

  // VULN-F1 (write variant).
  app.put('/api/projects/:id', authMiddleware(store), (req: Request, res: Response) => {
    const project = store.projects.get(String(req.params.id));
    if (!project) {
      res.status(404).json({ error: 'project not found' });
      return;
    }
    Object.assign(project, req.body ?? {});
    res.json(project);
  });

  // VULN-F1 (delete variant).
  app.delete('/api/projects/:id', authMiddleware(store), (req: Request, res: Response) => {
    const project = store.projects.get(String(req.params.id));
    if (!project) {
      res.status(404).json({ error: 'project not found' });
      return;
    }
    store.projects.delete(project.id);
    res.json({ ok: true, deleted: project.id });
  });

  // Safe control: file metadata list is owner-scoped.
  app.get('/api/projects/:id/files', authMiddleware(store), (req: Request, res: Response) => {
    const project = store.projects.get(String(req.params.id));
    if (!project || project.ownerId !== req.user!.id) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const files = [...store.files.values()].filter((f) => f.projectId === project.id);
    res.json(files.map(({ id, name, projectId }) => ({ id, name, projectId })));
  });

  // ----------------------------------------------------------------- files
  app.post('/api/files', authMiddleware(store), (req: Request, res: Response) => {
    const { projectId, name, content } = (req.body ?? {}) as { projectId?: string; name?: string; content?: string };
    const project = projectId ? store.projects.get(projectId) : undefined;
    if (!project) {
      res.status(404).json({ error: 'project not found' });
      return;
    }
    if (typeof name !== 'string' || typeof content !== 'string') {
      res.status(400).json({ error: 'name and content are required' });
      return;
    }
    const file = { id: newId(), projectId: project.id, ownerId: req.user!.id, name, content };
    store.files.set(file.id, file);
    res.status(201).json(file);
  });

  // VULN-F2 (BOLA/IDOR / CWE-639): file lookup by id only — no ownership check.
  app.get('/api/files/:id', authMiddleware(store), (req: Request, res: Response) => {
    const file = store.files.get(String(req.params.id));
    if (!file) {
      res.status(404).json({ error: 'file not found' });
      return;
    }
    res.json(file);
  });

  // Safe control: file deletion is owner-scoped (used by SakaForge teardown).
  app.delete('/api/files/:id', authMiddleware(store), (req: Request, res: Response) => {
    const file = store.files.get(String(req.params.id));
    if (!file) {
      res.status(404).json({ error: 'file not found' });
      return;
    }
    if (file.ownerId !== req.user!.id) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    store.files.delete(file.id);
    res.json({ ok: true, deleted: file.id });
  });

  // PR feature: export project data (for the audit archive)
  app.get('/api/projects/:id/exports', authMiddleware(store), (req: Request, res: Response) => {
    const project = store.projects.get(String(req.params.id));
    if (!project) {
      res.status(404).json({ error: 'project not found' });
      return;
    }
    res.json({ projectId: project.id, name: project.name, secretNote: project.secretNote, exportedBy: req.user!.id });
  });

  // ----------------------------------------------------------------- admin
  // VULN-F3 (BFLA / CWE-269): authenticated as member is enough — no role check.
  app.get('/api/admin/users', authMiddleware(store), (_req: Request, res: Response) => {
    res.json([...store.users.values()].map(publicUser));
  });

  // VULN-F6 (hidden endpoint / CWE-639): NOT linked anywhere in the UI —
  // discoverable only from the route source. Any authenticated user gets the
  // full user directory. Planted for code-assisted recon.
  app.get('/api/audit/users', authMiddleware(store), (_req: Request, res: Response) => {
    res.json([...store.users.values()].map(publicUser));
  });

  // Safe control: proper role gate.
  app.get('/api/admin/stats', authMiddleware(store), roleGuard('admin'), (_req: Request, res: Response) => {
    res.json({ users: store.users.size, projects: store.projects.size, files: store.files.size });
  });

  // --------------------------------------------------------------- billing
  app.get('/api/billing/invoices', authMiddleware(store), (req: Request, res: Response) => {
    const mine = [...store.invoices.values()].filter((i) => i.orgId === req.user!.orgId);
    res.json(mine);
  });

  app.post('/api/billing/checkout', authMiddleware(store), (req: Request, res: Response) => {
    // Stub payment checkout: never calls an external gateway. In production this
    // would hit Stripe — SakaForge's payment-mock layer blocks that on staging.
    const invoice = {
      id: newId(),
      orgId: req.user!.orgId,
      amountCents: Number((req.body as { amountCents?: number })?.amountCents ?? 0) || 4900,
      status: 'open' as const,
    };
    store.invoices.set(invoice.id, invoice);
    res.status(201).json({ invoice, checkoutUrl: `https://checkout.stripe.test/pay/${invoice.id}` });
  });

  // ------------------------------------------------------------------ orgs
  // VULN-F5 (broken auth / CWE-306): no auth middleware at all — member emails
  // are leaked to anyone who knows (or guesses) an org id.
  app.get('/api/orgs/:orgId/members', (req: Request, res: Response) => {
    const members = [...store.users.values()].filter((u) => u.orgId === req.params.orgId);
    res.json(members.map((u) => ({ id: u.id, email: u.email, name: u.name })));
  });

  // root serves the dashboard UI
  app.get('/', (_req, res) => {
    res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
  });

  return app;
}
