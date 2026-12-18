import { and, eq, inArray, notInArray, sql } from "drizzle-orm";
import type { BootstrapPermissionGrant } from "./config.js";
import type { Database } from "./database/client.js";
import type { EmailDomainService } from "./database/emailDomains.js";
import {
  defaultPermissions,
  emailDomainSuffixes,
  oidcPermissions,
  organizations,
  userPermissions,
  userApplications,
  users,
} from "./database/schema.js";
import { compactPermissionClauses, prunePermissionClauses } from "./permissions.js";
import { isRasterContentType } from "./security/images.js";

export interface UpstreamIdentity {
  provider: string;
  issuer: string;
  subject: string;
  email: string;
  displayName?: string;
  picture?: { data: Buffer; contentType: string };
}

export interface BasisStudentDetails {
  studentId: string | null;
  schoolDistrict: string | null;
}

/**
 * Basis student accounts use `<name><student-id>-<district>@basischina.com`.
 * Teacher and service accounts still expose their district but have no ID.
 */
export function deriveBasisStudentDetails(email: string): BasisStudentDetails {
  const normalizedEmail = email.trim().toLowerCase();
  const localPart = normalizedEmail.match(/^([^@]+)@basischina\.com$/)?.[1];
  if (!localPart) return { studentId: null, schoolDistrict: null };

  const student = localPart.match(/^.+?(\d+)-([a-z0-9]+)$/i);
  if (student) return { studentId: student[1]!, schoolDistrict: student[2]!.toLowerCase() };

  const district = localPart.match(/^.+-([a-z0-9]+)$/i);
  return { studentId: null, schoolDistrict: district ? district[1]!.toLowerCase() : null };
}

export function createIdentityService(
  db: Database,
  emailDomains: EmailDomainService,
  bootstrapGrants: BootstrapPermissionGrant[],
) {
  async function permissionsFor(userId: string, applicationId: string, database: Pick<Database, "select"> = db): Promise<string[]> {
    const [grants, definitions] = await Promise.all([
      database
        .select({ permission: userPermissions.permission })
        .from(userPermissions)
        .where(and(
          eq(userPermissions.userId, userId),
          eq(userPermissions.applicationId, applicationId),
        )),
      database
        .select({ permission: oidcPermissions.permission, description: oidcPermissions.description })
        .from(oidcPermissions)
        .where(eq(oidcPermissions.clientId, applicationId)),
    ]);
    if (!definitions.length) return [];
    return [...new Set(prunePermissionClauses(grants.map((row) => row.permission), definitions))].sort();
  }

  async function registerApplicationLogin(userId: string, applicationId: string, database: Pick<Database, "transaction"> = db): Promise<void> {
    await database.transaction(async (tx) => {
      const [created] = await tx
        .insert(userApplications)
        .values({ userId, applicationId })
        .onConflictDoNothing()
        .returning({ userId: userApplications.userId });
      const definitions = await tx
        .select({ permission: oidcPermissions.permission, description: oidcPermissions.description })
        .from(oidcPermissions)
        .where(eq(oidcPermissions.clientId, applicationId));

      if (created) {
        const defaults = await tx
          .select({ permission: defaultPermissions.permission })
          .from(defaultPermissions)
          .where(eq(defaultPermissions.applicationId, applicationId));
        if (defaults.length) {
          const clauses = compactPermissionClauses(
            defaults.map(({ permission }) => permission),
            definitions,
          );
          await tx.insert(userPermissions).values(clauses.map((permission) => ({
            userId,
            applicationId,
            permission,
          }))).onConflictDoNothing();
        }
      }

      const existing = await tx
        .select({ permission: userPermissions.permission })
        .from(userPermissions)
        .where(and(
          eq(userPermissions.userId, userId),
          eq(userPermissions.applicationId, applicationId),
        ));
      const keep = prunePermissionClauses(existing.map(({ permission }) => permission), definitions);
      if (!keep.length) {
        await tx.delete(userPermissions).where(and(
          eq(userPermissions.userId, userId),
          eq(userPermissions.applicationId, applicationId),
        ));
      } else {
        await tx.delete(userPermissions).where(and(
          eq(userPermissions.userId, userId),
          eq(userPermissions.applicationId, applicationId),
          notInArray(userPermissions.permission, keep),
        ));
        await tx.insert(userPermissions).values(keep.map((permission) => ({
          userId,
          applicationId,
          permission,
        }))).onConflictDoNothing();
      }
    });
  }

  async function upsertFromMicrosoft(identity: UpstreamIdentity) {
    const normalizedEmail = identity.email.trim().toLowerCase();
    const emailDomain = await emailDomains.resolveEmail(normalizedEmail);
    const { studentId, schoolDistrict } = deriveBasisStudentDetails(normalizedEmail);
    const [existing] = await db
      .select()
      .from(users)
      .where(
        and(
          eq(users.provider, identity.provider),
          eq(users.upstreamIssuer, identity.issuer),
          eq(users.upstreamSubject, identity.subject),
        ),
      )
      .limit(1);

    const id = existing?.id ?? crypto.randomUUID();
    const [user] = await db
      .insert(users)
      .values({
        id,
        provider: identity.provider,
        upstreamIssuer: identity.issuer,
        upstreamSubject: identity.subject,
        email: normalizedEmail,
        emailSuffixId: emailDomain?.suffixId,
        studentId,
        schoolDistrict,
        displayName: identity.displayName,
        picture: identity.picture?.data,
        pictureContentType: identity.picture?.contentType,
      })
      .onConflictDoUpdate({
        target: [users.provider, users.upstreamIssuer, users.upstreamSubject],
        set: {
          provider: identity.provider,
          email: normalizedEmail,
          emailSuffixId: emailDomain?.suffixId ?? null,
          studentId,
          schoolDistrict,
          displayName: identity.displayName,
          picture: identity.picture?.data,
          pictureContentType: identity.picture?.contentType,
          updatedAt: new Date(),
        },
      })
      .returning();

    const bootstrap = bootstrapGrants.find((grant) => grant.email === normalizedEmail);
    if (bootstrap?.permissions.length) {
      await db
        .insert(userPermissions)
        .values(bootstrap.permissions.map((permission) => ({
          userId: user!.id,
          applicationId: bootstrap.applicationId,
          permission,
        })))
        .onConflictDoNothing();
    }
    return user!;
  }

  async function findAccount(userId: string, database: Pick<Database, "select"> = db) {
    const [user] = await database.select().from(users).where(eq(users.id, userId)).limit(1);
    if (!user || user.disabled) return undefined;
    return {
      accountId: user.id,
      async claims(_use: string, scope: string) {
        const scopes = new Set(scope.split(" "));
        return {
          sub: user.id,
          ...(scopes.has("profile")
            ? {
                name: user.displayName,
                picture:
                  user.picture && user.pictureContentType && isRasterContentType(user.pictureContentType)
                    ? `data:${user.pictureContentType};base64,${user.picture.toString("base64")}`
                    : undefined,
              }
            : {}),
          ...(scopes.has("email")
            ? { email: user.email }
            : {}),
        };
      },
    };
  }

  async function findUsersByIds(ids: string[]) {
    return ids.length ? db.select().from(users).where(inArray(users.id, ids)) : [];
  }

  async function findUser(userId: string, database: Pick<Database, "select"> = db) {
    const [user] = await database.select().from(users).where(eq(users.id, userId)).limit(1);
    return user;
  }

  async function organizationForUser(userId: string) {
    const [row] = await db.select({
      id: organizations.id,
      organizationId: organizations.organizationId,
      firstParty: organizations.firstParty,
      createdAt: organizations.createdAt,
      updatedAt: organizations.updatedAt,
    })
      .from(users)
      .leftJoin(emailDomainSuffixes, eq(users.emailSuffixId, emailDomainSuffixes.id))
      .leftJoin(organizations, eq(emailDomainSuffixes.organizationId, organizations.id))
      .where(eq(users.id, userId))
      .limit(1);
    return row?.id ? row : undefined;
  }

  const findUserCompactStmt = db
    .select({
      id: users.id,
      disabled: users.disabled,
      tokensValidAfter: users.tokensValidAfter,
    })
    .from(users)
    .where(eq(users.id, sql.placeholder("id")))
    .limit(1)
    .prepare("find_user_compact");

  async function findUserCompact(userId: string) {
    const [user] = await findUserCompactStmt.execute({ id: userId });
    return user;
  }

  return {
    upsertFromMicrosoft, findAccount, permissionsFor, registerApplicationLogin, findUsersByIds, findUser, findUserCompact, organizationForUser,
  };
}

export type IdentityService = ReturnType<typeof createIdentityService>;
