export type Role = 'member' | 'admin';

export interface User {
  id: string;
  email: string;
  name: string;
  role: Role;
  orgId: string;
  passwordHash: string;
}

export interface Org {
  id: string;
  name: string;
}

export interface Project {
  id: string;
  name: string;
  ownerId: string;
  orgId: string;
  secretNote: string;
}

export interface FileDoc {
  id: string;
  projectId: string;
  ownerId: string;
  name: string;
  content: string;
}

export interface Invoice {
  id: string;
  orgId: string;
  amountCents: number;
  status: 'paid' | 'open';
}

/** Public shape of a user — never includes passwordHash. */
export type PublicUser = Omit<User, 'passwordHash'>;
