import { initializeApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {
  collection,
  doc,
  getDocFromServer,
  getFirestore,
  limit,
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  where,
  type Timestamp,
} from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';
import type { AssetWatcherRecord, PublicFeedItem, ScanReport } from '../types/scanner';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
export const googleAuthProvider = new GoogleAuthProvider();

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export async function testFirestoreConnection(): Promise<void> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}

export async function signInWithGoogle(): Promise<User> {
  const result = await signInWithPopup(auth, googleAuthProvider);
  if (result.user) {
    await syncUserProfile(result.user);
  }
  return result.user;
}

export async function signOutUser(): Promise<void> {
  await signOut(auth);
}

export async function syncUserProfile(user: User): Promise<void> {
  if (!user.emailVerified || !user.email) return;
  const path = `users/${user.uid}`;
  try {
    const ref = doc(db, 'users', user.uid);
    const snap = await getDocFromServer(ref);
    if (!snap.exists()) {
      await setDoc(ref, {
        uid: user.uid,
        email: user.email.slice(0, 254),
        displayName: (user.displayName || 'Developer').slice(0, 120),
        createdAt: serverTimestamp(),
      });
    }
  } catch (error) {
    // Non-blocking profile sync; report structured info if permission fails
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function persistScanToFirestore(
  report: ScanReport,
  ownerUid: string,
  isPublic = true
): Promise<void> {
  const safeId = report.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  const path = `scanned_assets/${safeId}`;
  try {
    const payload: Record<string, unknown> = {
      id: safeId,
      assetName: (report.assetName || 'Roblox Asset').slice(0, 180),
      sourceType: report.sourceType,
      riskLevel: report.riskLevel,
      trustScore: Math.max(0, Math.min(100, Math.round(report.trustScore))),
      totalScripts: Math.max(0, Math.round(report.totalScripts)),
      flaggedCount: Math.max(0, Math.round(report.flaggedCount)),
      summary: (report.summary || 'Scan completed.').slice(0, 2000),
      isPublic,
      ownerUid,
      lastScannedAt: serverTimestamp(),
    };
    if (report.assetId) {
      payload.assetId = report.assetId.slice(0, 64);
    }
    if (report.fileHash) {
      payload.fileHash = report.fileHash.slice(0, 128);
    }
    await setDoc(doc(db, 'scanned_assets', safeId), payload);
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export function subscribeToPublicScans(
  onItems: (items: PublicFeedItem[]) => void,
  onError?: (err: Error) => void
): () => void {
  const path = 'scanned_assets';
  const q = query(
    collection(db, path),
    where('isPublic', '==', true),
    orderBy('lastScannedAt', 'desc'),
    limit(5)
  );

  return onSnapshot(
    q,
    (snapshot) => {
      const items: PublicFeedItem[] = snapshot.docs.map((d) => {
        const data = d.data();
        const ts = data.lastScannedAt as Timestamp | undefined;
        return {
          id: String(data.id ?? d.id),
          assetId: data.assetId ? String(data.assetId) : undefined,
          fileHash: data.fileHash ? String(data.fileHash) : undefined,
          assetName: String(data.assetName ?? 'Roblox Asset'),
          sourceType: data.sourceType === 'file' ? 'file' : 'asset',
          riskLevel:
            data.riskLevel === 'Malicious' || data.riskLevel === 'Suspicious'
              ? data.riskLevel
              : 'Safe',
          trustScore: Number(data.trustScore ?? 100),
          totalScripts: Number(data.totalScripts ?? 0),
          flaggedCount: Number(data.flaggedCount ?? 0),
          summary: String(data.summary ?? ''),
          lastScannedAt: ts?.toDate ? ts.toDate().toISOString() : new Date().toISOString(),
        };
      });
      onItems(items);
    },
    (error) => {
      if (onError) {
        onError(error);
      } else {
        handleFirestoreError(error, OperationType.LIST, path);
      }
    }
  );
}

export async function persistWatcherToFirestore(params: {
  id: string;
  assetId: string;
  assetName: string;
  channel: 'discord' | 'email';
  discordWebhookUrl?: string;
  alertEmail?: string;
  ownerUid: string;
}): Promise<void> {
  const safeId = params.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  const path = `asset_watchers/${safeId}`;
  try {
    const payload: Record<string, unknown> = {
      id: safeId,
      assetId: params.assetId.slice(0, 64),
      assetName: params.assetName.slice(0, 180),
      channel: params.channel,
      ownerUid: params.ownerUid,
      createdAt: serverTimestamp(),
    };
    if (params.channel === 'discord' && params.discordWebhookUrl) {
      payload.discordWebhookUrl = params.discordWebhookUrl.slice(0, 300);
    } else if (params.channel === 'email' && params.alertEmail) {
      payload.alertEmail = params.alertEmail.slice(0, 254);
    }
    await setDoc(doc(db, 'asset_watchers', safeId), payload);
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export function subscribeToUserWatchers(
  ownerUid: string,
  onItems: (items: AssetWatcherRecord[]) => void,
  onError?: (err: Error) => void
): () => void {
  const path = 'asset_watchers';
  const q = query(
    collection(db, path),
    where('ownerUid', '==', ownerUid),
    orderBy('createdAt', 'desc'),
    limit(20)
  );

  return onSnapshot(
    q,
    (snapshot) => {
      const items: AssetWatcherRecord[] = snapshot.docs.map((d) => {
        const data = d.data();
        const ts = data.createdAt as Timestamp | undefined;
        return {
          id: String(data.id ?? d.id),
          assetId: String(data.assetId ?? ''),
          assetName: String(data.assetName ?? ''),
          channel: data.channel === 'email' ? 'email' : 'discord',
          discordWebhookUrl: data.discordWebhookUrl
            ? String(data.discordWebhookUrl)
            : undefined,
          alertEmail: data.alertEmail ? String(data.alertEmail) : undefined,
          createdAt: ts?.toDate ? ts.toDate().toISOString() : new Date().toISOString(),
        };
      });
      onItems(items);
    },
    (error) => {
      if (onError) {
        onError(error);
      } else {
        handleFirestoreError(error, OperationType.LIST, path);
      }
    }
  );
}
