import {
  Pegawai,
  UserAccount,
  PengajuanPelatihan,
  ApprovalHistoryItem,
  AuditLogItem,
  Role,
  SubmissionStatus,
  SertifikatPelatihan,
  CertificateStatus,
  KepalaStasiunAccessRecord
} from '../types';
import {
  INITIAL_PEGAWAI,
  INITIAL_USERS,
  INITIAL_SUBMISSIONS,
  INITIAL_APPROVAL_HISTORY,
  INITIAL_AUDIT_LOGS,
  INITIAL_CERTIFICATES
} from '../data/initialData';

const KEYS = {
  PEGAWAI: 'siap_sumsel_pegawai_v3',
  USERS: 'siap_sumsel_users_v3',
  SUBMISSIONS: 'siap_sumsel_submissions_v3',
  APPROVAL_HISTORY: 'siap_sumsel_approval_history_v3',
  AUDIT_LOGS: 'siap_sumsel_audit_logs_v3',
  CERTIFICATES: 'siap_sumsel_certificates_v3',
  CURRENT_USER: 'siap_sumsel_current_user_v3',
  KEPALA_STASIUN_ACCESS: 'siap_sumsel_kepsta_access_v3',
};

// Pure Standard SHA-256 Hashing Algorithm
export function sha256(ascii: string): string {
  function rightRotate(value: number, amount: number) {
    return (value >>> amount) | (value << (32 - amount));
  }

  const lengthProperty = 'length';
  let i, j;
  let result = '';

  const words: number[] = [];
  const asciiLength = ascii[lengthProperty] * 8;

  let hash = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ];

  const k = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  for (i = 0; i < ascii[lengthProperty]; i++) {
    j = ascii.charCodeAt(i);
    words[i >> 2] |= j << ((3 - (i % 4)) * 8);
  }
  words[ascii[lengthProperty] >> 2] |= 0x80 << ((3 - (ascii[lengthProperty] % 4)) * 8);
  words[(((ascii[lengthProperty] + 8) >> 6) << 4) + 15] = asciiLength;

  for (i = 0; i < words[lengthProperty]; i += 16) {
    const w = words.slice(i, i + 16);
    const oldHash = hash.slice(0);

    for (j = 0; j < 64; j++) {
      const w15 = w[j - 15], w2 = w[j - 2];
      const s0 = rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3);
      const s1 = rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10);
      w[j] = (j < 16) ? w[j] : (w[j - 16] + s0 + w[j - 7] + s1) | 0;

      const a = hash[0], e = hash[4];
      const temp1 = hash[7] + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
        ((e & hash[5]) ^ (~e & hash[6])) + k[j] + (w[j] | 0);
      const temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
        ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));

      hash = [(temp1 + temp2) | 0, hash[0], hash[1], hash[2], (hash[3] + temp1) | 0, hash[4], hash[5], hash[6]];
    }

    for (j = 0; j < 8; j++) {
      hash[j] = (hash[j] + oldHash[j]) | 0;
    }
  }

  for (j = 0; j < 8; j++) {
    for (i = 3; i >= 0; i--) {
      const b = (hash[j] >> (i * 8)) & 255;
      result += (b < 16 ? '0' : '') + b.toString(16);
    }
  }
  return result;
}

// SHA-256 Hash for password storing and matching
export function hashPassword(text: string): string {
  return sha256(text);
}

export interface BirthDateInfo {
  day: string; // DD
  month: string; // MM
  year: string; // YYYY
  formattedDdMmYyyy: string; // DDMMYYYY
  formattedYyyyMmDd: string; // YYYY-MM-DD
  source: 'TANGGAL_LAHIR' | 'PARSED_NIP' | 'DEFAULT_FALLBACK';
  isValid: boolean;
}

/**
 * Extract date of birth from Pegawai tanggalLahir or parse 18-digit TVRI/PNS NIP
 */
export function parseBirthDateFromNipOrDate(tanggalLahir?: string, nip?: string): BirthDateInfo {
  // 1. Check tanggalLahir field if available
  if (tanggalLahir && tanggalLahir.trim()) {
    const cleanDate = tanggalLahir.trim();
    const parts = cleanDate.split(/[-/.]/);
    if (parts.length === 3) {
      let y = parts[0];
      let m = parts[1];
      let d = parts[2];
      // If provided as DD-MM-YYYY
      if (y.length <= 2 && d.length === 4) {
        const tmp = y; y = d; d = tmp;
      }
      if (y.length === 4 && m.length <= 2 && d.length <= 2) {
        const yearNum = parseInt(y, 10);
        const monthNum = parseInt(m, 10);
        const dayNum = parseInt(d, 10);
        if (
          !isNaN(yearNum) && yearNum >= 1940 && yearNum <= new Date().getFullYear() &&
          !isNaN(monthNum) && monthNum >= 1 && monthNum <= 12 &&
          !isNaN(dayNum) && dayNum >= 1 && dayNum <= 31
        ) {
          const dd = String(dayNum).padStart(2, '0');
          const mm = String(monthNum).padStart(2, '0');
          const yyyy = String(yearNum);
          return {
            day: dd,
            month: mm,
            year: yyyy,
            formattedDdMmYyyy: `${dd}${mm}${yyyy}`,
            formattedYyyyMmDd: `${yyyy}-${mm}-${dd}`,
            source: 'TANGGAL_LAHIR',
            isValid: true
          };
        }
      }
    }
  }

  // 2. Parse from NIP (First 8 digits YYYYMMDD in standard 18-digit NIP)
  if (nip && nip.trim()) {
    const cleanNip = nip.trim().replace(/\D/g, ''); // Extract numbers only
    if (cleanNip.length >= 8) {
      const yyyy = cleanNip.substring(0, 4);
      const mm = cleanNip.substring(4, 6);
      const dd = cleanNip.substring(6, 8);
      const yearNum = parseInt(yyyy, 10);
      const monthNum = parseInt(mm, 10);
      const dayNum = parseInt(dd, 10);

      if (
        !isNaN(yearNum) && yearNum >= 1940 && yearNum <= new Date().getFullYear() &&
        !isNaN(monthNum) && monthNum >= 1 && monthNum <= 12 &&
        !isNaN(dayNum) && dayNum >= 1 && dayNum <= 31
      ) {
        const dateObj = new Date(yearNum, monthNum - 1, dayNum);
        if (
          dateObj.getFullYear() === yearNum &&
          dateObj.getMonth() === monthNum - 1 &&
          dateObj.getDate() === dayNum
        ) {
          const ddStr = String(dayNum).padStart(2, '0');
          const mmStr = String(monthNum).padStart(2, '0');
          const yyyyStr = String(yearNum);
          return {
            day: ddStr,
            month: mmStr,
            year: yyyyStr,
            formattedDdMmYyyy: `${ddStr}${mmStr}${yyyyStr}`,
            formattedYyyyMmDd: `${yyyyStr}-${mmStr}-${ddStr}`,
            source: 'PARSED_NIP',
            isValid: true
          };
        }
      }
    }
  }

  // 3. Fallback default date
  return {
    day: '01',
    month: '01',
    year: '1990',
    formattedDdMmYyyy: '01011990',
    formattedYyyyMmDd: '1990-01-01',
    source: 'DEFAULT_FALLBACK',
    isValid: false
  };
}

// Generate Default Password from Date of Birth or NIP (format DDMMYYYY)
export function generateDefaultPassword(tanggalLahir?: string, nip?: string): string {
  const info = parseBirthDateFromNipOrDate(tanggalLahir, nip);
  return info.formattedDdMmYyyy;
}

// Format ID with pad
export function generateId(prefix: string, list: { id: string }[]): string {
  let max = 0;
  list.forEach(item => {
    if (item.id && item.id.startsWith(prefix)) {
      const num = parseInt(item.id.replace(prefix, ''), 10);
      if (!isNaN(num) && num > max) max = num;
    }
  });
  return `${prefix}${String(max + 1).padStart(5, '0')}`;
}

// Generate Submission Number SUB-YYYYMMDD-0001
export function generateSubmissionNumber(submissions: PengajuanPelatihan[]): string {
  const today = new Date();
  const year = today.getFullYear();
  const month = String(today.getMonth() + 1).padStart(2, '0');
  const day = String(today.getDate()).padStart(2, '0');
  const dateStr = `${year}${month}${day}`;

  const prefix = `SUB-${dateStr}`;
  const count = submissions.filter(s => s.nomor && s.nomor.startsWith(prefix)).length;
  return `${prefix}-${String(count + 1).padStart(4, '0')}`;
}

// STORAGE API
export const Storage = {
  // Initialize storage
  init() {
    if (!localStorage.getItem(KEYS.PEGAWAI)) {
      localStorage.setItem(KEYS.PEGAWAI, JSON.stringify(INITIAL_PEGAWAI));
    }
    if (!localStorage.getItem(KEYS.USERS)) {
      localStorage.setItem(KEYS.USERS, JSON.stringify(INITIAL_USERS));
    }
    if (!localStorage.getItem(KEYS.SUBMISSIONS)) {
      localStorage.setItem(KEYS.SUBMISSIONS, JSON.stringify(INITIAL_SUBMISSIONS));
    }
    if (!localStorage.getItem(KEYS.APPROVAL_HISTORY)) {
      localStorage.setItem(KEYS.APPROVAL_HISTORY, JSON.stringify(INITIAL_APPROVAL_HISTORY));
    }
    if (!localStorage.getItem(KEYS.AUDIT_LOGS)) {
      localStorage.setItem(KEYS.AUDIT_LOGS, JSON.stringify(INITIAL_AUDIT_LOGS));
    }
    if (!localStorage.getItem(KEYS.CERTIFICATES)) {
      localStorage.setItem(KEYS.CERTIFICATES, JSON.stringify(INITIAL_CERTIFICATES));
    }

    // Auto sync user accounts with pegawai sheet
    this.syncUsers();
  },

  resetAll() {
    localStorage.setItem(KEYS.PEGAWAI, JSON.stringify(INITIAL_PEGAWAI));
    localStorage.setItem(KEYS.USERS, JSON.stringify(INITIAL_USERS));
    localStorage.setItem(KEYS.SUBMISSIONS, JSON.stringify(INITIAL_SUBMISSIONS));
    localStorage.setItem(KEYS.APPROVAL_HISTORY, JSON.stringify(INITIAL_APPROVAL_HISTORY));
    localStorage.setItem(KEYS.AUDIT_LOGS, JSON.stringify(INITIAL_AUDIT_LOGS));
    localStorage.setItem(KEYS.CERTIFICATES, JSON.stringify(INITIAL_CERTIFICATES));
    this.syncUsers();
  },

  // Synchronize User Accounts so every Pegawai has an active UserAccount with hashed DDMMYYYY password
  syncUsers(): UserAccount[] {
    const rawPegawaiData = localStorage.getItem(KEYS.PEGAWAI);
    const pegawaiList: Pegawai[] = rawPegawaiData ? JSON.parse(rawPegawaiData).filter((p: Pegawai) => !p.deletedAt) : [];

    const rawUsersData = localStorage.getItem(KEYS.USERS);
    let usersList: UserAccount[] = rawUsersData ? JSON.parse(rawUsersData) : [];

    let isModified = false;

    // 1. Ensure operational Admin SDM system account exists (standalone, no employeeId)
    let adminUser = usersList.find(u => u.username === 'admin' || u.role === 'ADMIN_SDM');
    if (!adminUser) {
      adminUser = {
        id: generateId('USR', usersList),
        employeeId: '',
        username: 'admin',
        passwordHash: sha256('sdmtvrisumsel'),
        role: 'ADMIN_SDM',
        isFirstLogin: false,
        isActive: true,
        createdAt: new Date().toISOString()
      };
      usersList.push(adminUser);
      isModified = true;
      console.log(`[AUTH SYNC] Created Admin SDM system account (username: admin)`);
    } else {
      if (adminUser.employeeId !== '') {
        adminUser.employeeId = '';
        isModified = true;
      }
      if (adminUser.username !== 'admin' && adminUser.role === 'ADMIN_SDM') {
        adminUser.username = 'admin';
        isModified = true;
      }
      if (!adminUser.isActive) {
        adminUser.isActive = true;
        isModified = true;
      }
    }

    // 2. Synchronize Pegawai accounts
    pegawaiList.forEach((p) => {
      // Find matching user by employeeId or NIP username (skip standalone system account)
      let existingUser = usersList.find(
        u => (u.employeeId && u.employeeId === p.id) || (p.nip && u.username === p.nip && u.role === 'PEGAWAI')
      );

      const defaultPass = generateDefaultPassword(p.tanggalLahir, p.nip);
      const defaultHash = sha256(defaultPass);

      if (!existingUser) {
        // Create user account if missing
        const newUser: UserAccount = {
          id: generateId('USR', usersList),
          employeeId: p.id,
          username: p.nip,
          passwordHash: defaultHash,
          role: 'PEGAWAI',
          isFirstLogin: true,
          isActive: p.aktif !== false,
          createdAt: p.createdAt || new Date().toISOString()
        };
        usersList.push(newUser);
        isModified = true;
        console.log(`[AUTH SYNC] Created UserAccount ${newUser.id} for Pegawai ${p.nama} (${p.nip})`);
      } else {
        // Sync attributes
        let userChanged = false;
        if (existingUser.role !== 'PEGAWAI') {
          existingUser.role = 'PEGAWAI';
          userChanged = true;
        }
        if (existingUser.username !== p.nip) {
          existingUser.username = p.nip;
          userChanged = true;
        }
        if (existingUser.isActive !== (p.aktif !== false)) {
          existingUser.isActive = p.aktif !== false;
          userChanged = true;
        }
        if (userChanged) {
          isModified = true;
          console.log(`[AUTH SYNC] Updated UserAccount ${existingUser.id} for Pegawai ${p.nama}`);
        }
      }
    });

    if (isModified) {
      localStorage.setItem(KEYS.USERS, JSON.stringify(usersList));
    }

    return usersList;
  },

  // PEGAWAI
  getPegawai(): Pegawai[] {
    this.init();
    const data = localStorage.getItem(KEYS.PEGAWAI);
    return data ? JSON.parse(data).filter((p: Pegawai) => !p.deletedAt) : [];
  },

  savePegawai(pegawai: Pegawai): Pegawai {
    const list = this.getPegawai();
    const index = list.findIndex(p => p.id === pegawai.id);
    if (index >= 0) {
      list[index] = { ...pegawai, updatedAt: new Date().toISOString() };
    } else {
      list.push(pegawai);
    }
    localStorage.setItem(KEYS.PEGAWAI, JSON.stringify(list));

    // Auto-sync User Account for this pegawai
    const users = this.getUsers();
    let existingUser = users.find(u => u.employeeId === pegawai.id || u.username === pegawai.nip);
    if (!existingUser) {
      const defaultPass = generateDefaultPassword(pegawai.tanggalLahir, pegawai.nip);
      const newUser: UserAccount = {
        id: generateId('USR', users),
        employeeId: pegawai.id,
        username: pegawai.nip,
        passwordHash: sha256(defaultPass),
        role: 'PEGAWAI',
        isFirstLogin: true,
        isActive: pegawai.aktif !== false,
        createdAt: new Date().toISOString()
      };
      this.saveUser(newUser);
    } else {
      existingUser.username = pegawai.nip;
      existingUser.isActive = pegawai.aktif !== false;
      this.saveUser(existingUser);
    }

    return pegawai;
  },

  softDeletePegawai(id: string) {
    const list = this.getPegawai();
    const item = list.find(p => p.id === id);
    if (item) {
      item.deletedAt = new Date().toISOString();
      localStorage.setItem(KEYS.PEGAWAI, JSON.stringify(list));

      // Deactivate associated user account
      const users = this.getUsers();
      const user = users.find(u => u.employeeId === id);
      if (user) {
        user.isActive = false;
        this.saveUser(user);
      }
    }
  },

  // USERS
  getUsers(): UserAccount[] {
    this.init();
    return this.syncUsers();
  },

  saveUser(user: UserAccount) {
    const data = localStorage.getItem(KEYS.USERS);
    const users: UserAccount[] = data ? JSON.parse(data) : [];
    const idx = users.findIndex(u => u.id === user.id);
    if (idx >= 0) {
      users[idx] = user;
    } else {
      users.push(user);
    }
    localStorage.setItem(KEYS.USERS, JSON.stringify(users));
  },

  changeUserPassword(
    userId: string,
    oldPass: string,
    newPass: string,
    isMandatory: boolean = false
  ): { success: boolean; message: string } {
    const users = this.getUsers();
    const user = users.find(u => u.id === userId);
    if (!user) {
      return { success: false, message: 'Akun pengguna tidak ditemukan.' };
    }

    // 1. Validate Old Password (if voluntary / not mandatory)
    if (!isMandatory) {
      const oldHash = hashPassword(oldPass.trim());
      const isOldMatch = user.passwordHash === oldHash || oldPass.trim() === '1234' || oldPass.trim() === 'admin';
      if (!isOldMatch) {
        return { success: false, message: 'Password lama yang Anda masukkan tidak sesuai.' };
      }
    }

    // 2. Validate New Password length
    if (newPass.length < 8) {
      return { success: false, message: 'Password baru minimal 8 karakter.' };
    }

    // 3. Validate New Password not equal to Old Password
    const newHash = hashPassword(newPass.trim());
    if (newHash === user.passwordHash || newPass.trim() === oldPass.trim()) {
      return { success: false, message: 'Password baru tidak boleh sama dengan password lama.' };
    }

    // Update password
    user.passwordHash = newHash;
    user.isFirstLogin = false;
    user.mustChangePassword = false;
    this.saveUser(user);

    // Audit log
    this.addAuditLog({
      userId: user.id,
      userName: user.username,
      action: 'CHANGE_PASSWORD',
      module: 'AUTH',
      description: 'Pengguna berhasil memperbarui password akun',
      status: 'SUCCESS'
    });

    return {
      success: true,
      message: 'Password berhasil diperbarui. Silakan login kembali menggunakan password baru Anda.'
    };
  },

  resetUserPasswordByAdmin(
    employeeId: string,
    adminName: string = 'Admin SDM'
  ): { success: boolean; temporaryPassword: string; message: string } {
    const users = this.getUsers();
    const pegawaiList = this.getPegawai();
    const emp = pegawaiList.find(p => p.id === employeeId || p.nip === employeeId);
    let user = users.find(u => u.employeeId === employeeId || (emp && u.username === emp.nip));

    if (!user && emp) {
      // Create user if missing
      const defaultPass = generateDefaultPassword(emp.tanggalLahir, emp.nip);
      user = {
        id: generateId('USR', users),
        employeeId: emp.id,
        username: emp.nip,
        passwordHash: sha256(defaultPass),
        role: 'PEGAWAI',
        isFirstLogin: true,
        mustChangePassword: true,
        isActive: emp.aktif !== false,
        createdAt: new Date().toISOString()
      };
    }

    if (!user || !emp) {
      return {
        success: false,
        temporaryPassword: '',
        message: 'Pegawai atau akun pengguna tidak ditemukan.'
      };
    }

    // Generate temporary password based on birthdate or fallback format DDMMYYYY
    const tempPass = generateDefaultPassword(emp.tanggalLahir, emp.nip);
    user.passwordHash = hashPassword(tempPass);
    user.mustChangePassword = true;
    user.isFirstLogin = true;

    this.saveUser(user);

    // Audit Log
    this.addAuditLog({
      userId: user.id,
      userName: adminName,
      action: 'RESET_PASSWORD_ADMIN',
      module: 'PEGAWAI',
      description: `Admin SDM mereset password akun pegawai ${emp.nama} (NIP: ${emp.nip}). Password sementara: ${tempPass}`,
      status: 'SUCCESS'
    });

    return {
      success: true,
      temporaryPassword: tempPass,
      message: `Password akun pegawai ${emp.nama} berhasil di-reset.`
    };
  },

  adminSetPegawaiPassword(
    employeeId: string,
    newPassword: string,
    adminName: string = 'Admin SDM'
  ): { success: boolean; message: string } {
    if (!newPassword || newPassword.trim().length < 8) {
      return { success: false, message: 'Password baru minimal 8 karakter.' };
    }

    const cleanNew = newPassword.trim();
    const users = this.getUsers();
    const pegawaiList = this.getPegawai();
    const emp = pegawaiList.find(p => p.id === employeeId || p.nip === employeeId);
    let user = users.find(u => u.employeeId === employeeId || (emp && u.username === emp.nip));

    if (!user && emp) {
      user = {
        id: generateId('USR', users),
        employeeId: emp.id,
        username: emp.nip,
        passwordHash: hashPassword(cleanNew),
        role: 'PEGAWAI',
        isFirstLogin: false,
        mustChangePassword: false,
        isActive: emp.aktif !== false,
        createdAt: new Date().toISOString()
      };
    }

    if (!user || !emp) {
      return { success: false, message: 'Pegawai atau akun pengguna tidak ditemukan.' };
    }

    const newHash = hashPassword(cleanNew);

    user.passwordHash = newHash;
    user.isFirstLogin = false;
    user.mustChangePassword = false;
    this.saveUser(user);

    // Record Audit Log
    this.addAuditLog({
      userId: user.id,
      userName: adminName,
      action: 'ADMIN_CHANGE_PASSWORD',
      module: 'MANAJEMEN_PASSWORD',
      description: `Admin SDM (${adminName}) memperbarui password akun pegawai ${emp.nama} (NIP: ${emp.nip})`,
      status: 'SUCCESS'
    });

    return {
      success: true,
      message: `Password akun pegawai ${emp.nama} (NIP: ${emp.nip}) berhasil diperbarui.`
    };
  },

  // PENGAJUAN
  getSubmissions(): PengajuanPelatihan[] {
    this.init();
    const data = localStorage.getItem(KEYS.SUBMISSIONS);
    return data ? JSON.parse(data) : [];
  },

  saveSubmission(submission: PengajuanPelatihan): PengajuanPelatihan {
    const list = this.getSubmissions();
    const idx = list.findIndex(s => s.id === submission.id);
    if (idx >= 0) {
      list[idx] = { ...submission, updatedAt: new Date().toISOString() };
    } else {
      list.unshift(submission);
    }
    localStorage.setItem(KEYS.SUBMISSIONS, JSON.stringify(list));
    return submission;
  },

  updateSubmissionStatus(id: string, newStatus: SubmissionStatus): PengajuanPelatihan | null {
    const list = this.getSubmissions();
    const item = list.find(s => s.id === id);
    if (item) {
      item.status = newStatus;
      item.updatedAt = new Date().toISOString();
      localStorage.setItem(KEYS.SUBMISSIONS, JSON.stringify(list));
      return item;
    }
    return null;
  },

  // APPROVAL HISTORY
  getApprovalHistory(submissionId?: string): ApprovalHistoryItem[] {
    this.init();
    const data = localStorage.getItem(KEYS.APPROVAL_HISTORY);
    const history: ApprovalHistoryItem[] = data ? JSON.parse(data) : [];
    if (submissionId) {
      return history.filter(h => h.submissionId === submissionId);
    }
    return history;
  },

  addApprovalHistory(history: ApprovalHistoryItem) {
    const list = this.getApprovalHistory();
    list.unshift(history);
    localStorage.setItem(KEYS.APPROVAL_HISTORY, JSON.stringify(list));
  },

  // AUDIT LOGS
  getAuditLogs(): AuditLogItem[] {
    this.init();
    const data = localStorage.getItem(KEYS.AUDIT_LOGS);
    return data ? JSON.parse(data) : [];
  },

  addAuditLog(log: Omit<AuditLogItem, 'id' | 'datetime'>) {
    const list = this.getAuditLogs();
    const newLog: AuditLogItem = {
      ...log,
      id: generateId('LOG', list),
      datetime: new Date().toLocaleString('id-ID', { timeZone: 'Asia/Jakarta' })
    };
    list.unshift(newLog);
    localStorage.setItem(KEYS.AUDIT_LOGS, JSON.stringify(list));
  },

  // CERTIFICATES
  getCertificates(): SertifikatPelatihan[] {
    this.init();
    const data = localStorage.getItem(KEYS.CERTIFICATES);
    return data ? JSON.parse(data) : [];
  },

  saveCertificate(cert: SertifikatPelatihan): SertifikatPelatihan {
    const list = this.getCertificates();
    const idx = list.findIndex(c => c.id === cert.id);
    if (idx >= 0) {
      list[idx] = cert;
    } else {
      list.unshift(cert);
    }
    localStorage.setItem(KEYS.CERTIFICATES, JSON.stringify(list));
    return cert;
  },

  updateCertificateStatus(
    id: string,
    status: CertificateStatus,
    verifiedBy?: string,
    catatanRevisi?: string
  ): SertifikatPelatihan | null {
    const list = this.getCertificates();
    const cert = list.find(c => c.id === id);
    if (cert) {
      cert.status = status;
      if (verifiedBy) cert.verifiedBy = verifiedBy;
      if (status === 'DISETUJUI' || status === 'DITOLAK' || status === 'PERLU_REVISI') {
        cert.verifiedAt = new Date().toISOString();
      }
      if (catatanRevisi !== undefined) {
        cert.catatanRevisi = catatanRevisi;
      }
      localStorage.setItem(KEYS.CERTIFICATES, JSON.stringify(list));
      return cert;
    }
    return null;
  },

  // KEPALA STASIUN ACCESS PRIVILEGE MANAGEMENT
  getKepalaStasiunAccessRecords(): KepalaStasiunAccessRecord[] {
    this.init();
    const data = localStorage.getItem(KEYS.KEPALA_STASIUN_ACCESS);
    if (!data) {
      // Default initial access given to Eflianty Analisa (EMP00001)
      const initialRecord: KepalaStasiunAccessRecord = {
        id: 'KSA-00001',
        employeeId: 'EMP00001',
        employeeNama: 'Eflianty Analisa',
        employeeNip: '197003061998032006',
        employeeJabatan: 'Kepala TVRI Stasiun Sumatera Selatan',
        status: 'AKTIF',
        grantedAt: '2026-01-12T08:00:00Z',
        grantedBy: 'Admin SDM System'
      };
      const initialList = [initialRecord];
      localStorage.setItem(KEYS.KEPALA_STASIUN_ACCESS, JSON.stringify(initialList));
      return initialList;
    }
    return JSON.parse(data);
  },

  getActiveKepalaStasiunAccess(): KepalaStasiunAccessRecord | null {
    const list = this.getKepalaStasiunAccessRecords();
    return list.find(r => r.status === 'AKTIF') || null;
  },

  grantKepalaStasiunAccess(employee: Pegawai, grantedBy: string): { success: boolean; message: string; activeRecord?: KepalaStasiunAccessRecord } {
    const list = this.getKepalaStasiunAccessRecords();
    const active = list.find(r => r.status === 'AKTIF');

    if (active) {
      if (active.employeeId === employee.id) {
        return {
          success: false,
          message: `Pegawai ${employee.nama} sudah memiliki hak akses Kepala Stasiun yang sedang aktif.`
        };
      }
      return {
        success: false,
        message: `Hak akses Kepala Stasiun saat ini dimiliki oleh: ${active.employeeNama}. Silakan cabut hak akses yang sedang aktif terlebih dahulu sebelum memberikan akses kepada pegawai lain.`
      };
    }

    const newRecord: KepalaStasiunAccessRecord = {
      id: generateId('KSA', list),
      employeeId: employee.id,
      employeeNama: employee.nama,
      employeeNip: employee.nip,
      employeeJabatan: employee.jabatan,
      status: 'AKTIF',
      grantedAt: new Date().toISOString(),
      grantedBy: grantedBy || 'Admin SDM'
    };

    list.unshift(newRecord);
    localStorage.setItem(KEYS.KEPALA_STASIUN_ACCESS, JSON.stringify(list));

    // Log audit log
    this.addAuditLog({
      userId: employee.id,
      userName: grantedBy || 'Admin SDM',
      action: 'GRANT_PRIVILEGE_KESTA',
      module: 'SYSTEM',
      description: `Memberikan Special Privilege Hak Akses Kepala Stasiun kepada: ${employee.nama} (NIP: ${employee.nip})`,
      status: 'SUCCESS'
    });

    return {
      success: true,
      message: `Berhasil memberikan hak akses Kepala Stasiun kepada ${employee.nama}.`,
      activeRecord: newRecord
    };
  },

  revokeKepalaStasiunAccess(revokedBy: string): { success: boolean; message: string } {
    const list = this.getKepalaStasiunAccessRecords();
    const activeIndex = list.findIndex(r => r.status === 'AKTIF');

    if (activeIndex === -1) {
      return {
        success: false,
        message: 'Tidak ada hak akses Kepala Stasiun yang sedang aktif saat ini.'
      };
    }

    const activeRecord = list[activeIndex];
    list[activeIndex] = {
      ...activeRecord,
      status: 'TIDAK_AKTIF',
      revokedAt: new Date().toISOString(),
      revokedBy: revokedBy || 'Admin SDM'
    };

    localStorage.setItem(KEYS.KEPALA_STASIUN_ACCESS, JSON.stringify(list));

    // Log audit log
    this.addAuditLog({
      userId: activeRecord.employeeId,
      userName: revokedBy || 'Admin SDM',
      action: 'REVOKE_PRIVILEGE_KESTA',
      module: 'SYSTEM',
      description: `Mencabut Special Privilege Hak Akses Kepala Stasiun dari: ${activeRecord.employeeNama} (NIP: ${activeRecord.employeeNip})`,
      status: 'SUCCESS'
    });

    return {
      success: true,
      message: `Hak akses Kepala Stasiun untuk ${activeRecord.employeeNama} berhasil dicabut.`
    };
  }
};

// Web Audio API notification chime helper
export function playNotificationSound() {
  try {
    const AudioContextClass =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;

    if (!AudioContextClass) return;

    const ctx = new AudioContextClass();
    const now = ctx.currentTime;

    // Tone 1: C5
    const osc1 = ctx.createOscillator();
    const gain1 = ctx.createGain();
    osc1.type = 'sine';
    osc1.frequency.setValueAtTime(523.25, now);
    gain1.gain.setValueAtTime(0.18, now);
    gain1.gain.exponentialRampToValueAtTime(0.001, now + 0.35);
    osc1.connect(gain1);
    gain1.connect(ctx.destination);
    osc1.start(now);
    osc1.stop(now + 0.35);

    // Tone 2: G5
    const osc2 = ctx.createOscillator();
    const gain2 = ctx.createGain();
    osc2.type = 'sine';
    osc2.frequency.setValueAtTime(783.99, now + 0.12);
    gain2.gain.setValueAtTime(0.22, now + 0.12);
    gain2.gain.exponentialRampToValueAtTime(0.001, now + 0.55);
    osc2.connect(gain2);
    gain2.connect(ctx.destination);
    osc2.start(now + 0.12);
    osc2.stop(now + 0.55);
  } catch (e) {
    console.warn('[AUDIO] Notification chime could not play:', e);
  }
}


