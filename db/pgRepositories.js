function mapUser(row) {
  if (!row) return null;
  return {
    _id: row.id,
    username: row.username,
    passwordHash: row.password_hash,
    role: row.role,
    fullName: row.full_name || row.username,
    email: row.email || null,
    emailVerified: Boolean(row.email_verified),
    lastLoginAt: row.last_login_at || null,
    mfaEnabled: row.mfa_enabled,
    mfaSecretEnc: row.mfa_secret_enc,
    failedLogins: row.failed_logins,
    lockedUntil: row.locked_until,
    createdAt: row.created_at,
  };
}

function mapUserProfile(row) {
  if (!row) return null;
  return {
    username: row.username,
    fullName: row.full_name,
    accountLast4: row.account_last4 || null,
    ifscMasked: row.ifsc_masked || null,
    bankName: row.bank_name || null,
    branchName: row.branch_name || null,
    bankingVerified: Boolean(row.banking_verified),
    pennyDropRef: row.penny_drop_ref || null,
    nameMatchScore: row.name_match_score ?? null,
    panMasked: row.pan_masked || null,
    aadhaarMasked: row.aadhaar_masked || null,
    phoneMasked: row.phone_masked || null,
    accountVerified: Boolean(row.account_verified),
    digilockerVerified: Boolean(row.digilocker_verified),
    digilockerName: row.digilocker_name || null,
    digilockerDocs: Array.isArray(row.digilocker_docs) ? row.digilocker_docs : [],
    digilockerVerifiedAt: row.digilocker_verified_at || null,
    kycStatus: row.kyc_status || 'pending',
    kycDetailsEnc: row.kyc_details_enc || null,
    blindHashes: row.blind_hashes || {},
    updatedAt: row.updated_at,
  };
}

function mapTask(row) {
  if (!row) return null;
  return {
    _id: row.id,
    employeeId: row.employee_id,
    type: row.type,
    action: row.action,
    severity: row.severity,
    dualControlRequired: row.dual_control_required,
    slaDueAt: row.sla_due_at,
    status: row.status,
    approvedBy: row.approved_by,
    secondApprovedBy: row.second_approved_by,
    rejectionReason: row.rejection_reason,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapEdge(row) {
  if (!row) return null;
  return {
    _id: row.id,
    from: row.from_node,
    to: row.to_node,
    relation: row.relation,
    toType: row.to_type,
    sensitivity: row.sensitivity,
    recordsExposed: row.records_exposed,
    createdAt: row.created_at,
  };
}

function mapPgDuplicateError(err) {
  if (err && err.code === '23505') {
    const dup = new Error(err.message);
    dup.code = 11000;
    return dup;
  }
  return err;
}

function createPgModels(pool) {
  const User = {
    async findOne({ username, email }) {
      if (email) {
        const { rows } = await pool.query('SELECT * FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1', [email]);
        return mapUser(rows[0]);
      }
      const { rows } = await pool.query('SELECT * FROM users WHERE username = $1 LIMIT 1', [username]);
      return mapUser(rows[0]);
    },

    async create({ username, passwordHash, role, fullName = null, email = null, emailVerified = false, mfaEnabled = false }) {
      try {
        const { rows } = await pool.query(
          `INSERT INTO users (username, password_hash, role, full_name, email, email_verified, mfa_enabled)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           RETURNING *`,
          [username, passwordHash, role, fullName, email, Boolean(emailVerified), Boolean(mfaEnabled)]
        );
        return mapUser(rows[0]);
      } catch (err) {
        throw mapPgDuplicateError(err);
      }
    },

    async updateOne({ username }, update = {}) {
      const sets = [];
      const params = [];
      const push = (col, val) => {
        params.push(val);
        sets.push(`${col} = $${params.length}`);
      };

      if (update.passwordHash !== undefined) push('password_hash', update.passwordHash);
      if (update.fullName !== undefined) push('full_name', update.fullName);
      if (update.email !== undefined) push('email', update.email);
      if (update.emailVerified !== undefined) push('email_verified', Boolean(update.emailVerified));
      if (update.lastLoginAt !== undefined) push('last_login_at', update.lastLoginAt);
      if (update.mfaEnabled !== undefined) push('mfa_enabled', Boolean(update.mfaEnabled));
      if (update.mfaSecretEnc !== undefined) push('mfa_secret_enc', update.mfaSecretEnc);
      if (update.failedLogins !== undefined) push('failed_logins', update.failedLogins);
      if (update.lockedUntil !== undefined) push('locked_until', update.lockedUntil);
      if (update.$unset?.lockedUntil) sets.push('locked_until = NULL');

      if (sets.length === 0) return { modifiedCount: 0 };
      params.push(username);
      const res = await pool.query(
        `UPDATE users SET ${sets.join(', ')} WHERE username = $${params.length}`,
        params
      );
      return { modifiedCount: res.rowCount };
    },
  };

  const Scan = {
    async create({ employeeId, risk, findings }) {
      const { rows } = await pool.query(
        `INSERT INTO scans (employee_id, risk, findings)
         VALUES ($1, $2, $3::jsonb)
         RETURNING id, employee_id, risk, findings, created_at`,
        [employeeId, risk, JSON.stringify(findings || [])]
      );
      const r = rows[0];
      return { _id: r.id, employeeId: r.employee_id, risk: r.risk, findings: r.findings, createdAt: r.created_at };
    },

    async aggregate() {
      const { rows } = await pool.query(`
        SELECT DISTINCT ON (employee_id)
          employee_id AS "_id",
          risk,
          findings,
          created_at AS "scannedAt"
        FROM scans
        ORDER BY employee_id, created_at DESC
      `);
      return rows.sort((a, b) => b.risk - a.risk);
    },

    findOne({ employeeId }) {
      const queryPromise = async () => {
        const { rows } = await pool.query(
          `SELECT employee_id, risk, findings, created_at
           FROM scans
           WHERE employee_id = $1
           ORDER BY created_at DESC
           LIMIT 1`,
          [employeeId]
        );
        if (!rows[0]) return null;
        return {
          employeeId: rows[0].employee_id,
          risk: rows[0].risk,
          findings: rows[0].findings,
          createdAt: rows[0].created_at,
        };
      };
      return {
        sort: () => ({
          lean: queryPromise,
        }),
      };
    },

    find({ employeeId }) {
      let sortDir = 'ASC';
      let limitVal = 30;
      const chain = {
        sort(spec = {}) {
          sortDir = spec.createdAt === -1 ? 'DESC' : 'ASC';
          return chain;
        },
        limit(n) {
          limitVal = Number(n) || 30;
          return chain;
        },
        select() {
          return chain;
        },
        async lean() {
          const { rows } = await pool.query(
            `SELECT risk, findings, created_at
             FROM scans
             WHERE employee_id = $1
             ORDER BY created_at ${sortDir}
             LIMIT $2`,
            [employeeId, limitVal]
          );
          return rows.map((r) => ({
            risk: r.risk,
            findings: r.findings,
            createdAt: r.created_at,
          }));
        },
      };
      return chain;
    },
  };

  const Task = {
    async updateMany(filter = {}, update = {}) {
      const params = [filter.employeeId, filter.status];
      let typeClause = '';
      if (filter.type?.$nin) {
        if (filter.type.$nin.length > 0) {
          params.push(filter.type.$nin);
          typeClause = `AND NOT (type = ANY($${params.length}::text[]))`;
        }
      } else if (filter.type?.$in) {
        if (filter.type.$in.length === 0) return { modifiedCount: 0 };
        params.push(filter.type.$in);
        typeClause = `AND type = ANY($${params.length}::text[])`;
      }

      const sets = ['updated_at = NOW()'];
      if (update.status !== undefined) {
        params.push(update.status);
        sets.push(`status = $${params.length}`);
      }
      if (update.$unset?.approvedBy) {
        sets.push('approved_by = NULL');
      }

      const res = await pool.query(
        `UPDATE tasks SET ${sets.join(', ')}
         WHERE employee_id = $1 AND status = $2 ${typeClause}`,
        params
      );
      return { modifiedCount: res.rowCount };
    },

    async bulkWrite(ops = []) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        for (const op of ops) {
          const u = op.updateOne;
          if (!u) continue;
          const ins = u.update?.$setOnInsert || {};
          await client.query(
            `INSERT INTO tasks (employee_id, type, action, severity, dual_control_required, sla_due_at, status)
             VALUES ($1, $2, $3, $4, $5, $6, 'pending')
             ON CONFLICT (employee_id, type) WHERE status = 'pending' DO NOTHING`,
            [
              u.filter.employeeId,
              u.filter.type,
              ins.action || '',
              ins.severity || 'high',
              Boolean(ins.dualControlRequired),
              ins.slaDueAt || null,
            ]
          );
        }
        await client.query('COMMIT');
        return { ok: 1 };
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    find(filter = {}) {
      let sortDir = 'DESC';
      const chain = {
        sort(spec = {}) {
          sortDir = spec.createdAt === 1 ? 'ASC' : 'DESC';
          return chain;
        },
        select() {
          return chain;
        },
        async lean() {
          const clauses = [];
          const params = [];
          if (filter.employeeId) {
            params.push(filter.employeeId);
            clauses.push(`employee_id = $${params.length}`);
          }
          if (filter.status) {
            params.push(filter.status);
            clauses.push(`status = $${params.length}`);
          }
          const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
          const { rows } = await pool.query(
            `SELECT * FROM tasks ${where} ORDER BY created_at ${sortDir}`,
            params
          );
          return rows.map(mapTask);
        },
      };
      return chain;
    },

    async findOneAndUpdate(filter = {}, update = {}) {
      const params = [filter._id];
      let statusClause = '';
      if (typeof filter.status === 'string') {
        params.push(filter.status);
        statusClause = `AND status = $${params.length}`;
      } else if (Array.isArray(filter.status?.$in)) {
        params.push(filter.status.$in);
        statusClause = `AND status = ANY($${params.length}::text[])`;
      }

      const sets = ['updated_at = NOW()'];
      if (update.status !== undefined) {
        params.push(update.status);
        sets.push(`status = $${params.length}`);
      }
      if (update.approvedBy !== undefined) {
        params.push(update.approvedBy);
        sets.push(`approved_by = $${params.length}`);
      }
      if (update.rejectionReason !== undefined) {
        params.push(update.rejectionReason);
        sets.push(`rejection_reason = $${params.length}`);
      }

      const { rows } = await pool.query(
        `UPDATE tasks SET ${sets.join(', ')} WHERE id = $1 ${statusClause} RETURNING *`,
        params
      );
      return mapTask(rows[0]);
    },

    async findById(id) {
      const { rows } = await pool.query('SELECT * FROM tasks WHERE id = $1 LIMIT 1', [id]);
      const mapped = mapTask(rows[0]);
      if (!mapped) return null;
      mapped.save = async function save() {
        await pool.query(
          `UPDATE tasks SET second_approved_by = $2, updated_at = NOW() WHERE id = $1`,
          [this._id, this.secondApprovedBy || null]
        );
        return this;
      };
      return mapped;
    },
  };

  const Audit = {
    findOne() {
      return {
        sort: async (spec = {}) => {
          const dir = spec.seq === 1 ? 'ASC' : 'DESC';
          const { rows } = await pool.query(
            `SELECT seq, username, action, status, at, prev, hash FROM audits ORDER BY seq ${dir} LIMIT 1`
          );
          return rows[0] || null;
        },
      };
    },

    async create({ seq, username, action, status, at, prev, hash }) {
      try {
        const { rows } = await pool.query(
          `INSERT INTO audits (seq, username, action, status, at, prev, hash)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           RETURNING seq, username, action, status, at, prev, hash`,
          [seq, username, action, status, at, prev, hash]
        );
        return rows[0];
      } catch (err) {
        throw mapPgDuplicateError(err);
      }
    },

    find() {
      let dir = 'ASC';
      let limitVal = null;
      const chain = {
        sort(spec = {}) {
          dir = spec.seq === -1 ? 'DESC' : 'ASC';
          return chain;
        },
        limit(n) {
          limitVal = Number(n) || 25;
          return chain;
        },
        select() {
          return chain;
        },
        async lean() {
          const limitSql = limitVal ? `LIMIT ${Number(limitVal)}` : '';
          const { rows } = await pool.query(
            `SELECT seq, username, action, status, at, prev, hash FROM audits ORDER BY seq ${dir} ${limitSql}`
          );
          return rows;
        },
      };
      return chain;
    },
  };

  const AccessEdge = {
    find() {
      return {
        async lean() {
          const { rows } = await pool.query('SELECT * FROM access_edges ORDER BY created_at ASC');
          return rows.map(mapEdge);
        },
      };
    },

    async findOneAndUpdate({ from, to }, data) {
      const { rows } = await pool.query(
        `INSERT INTO access_edges (from_node, to_node, to_type, relation, sensitivity, records_exposed)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (from_node, to_node) DO UPDATE SET
           to_type = EXCLUDED.to_type,
           relation = EXCLUDED.relation,
           sensitivity = EXCLUDED.sensitivity,
           records_exposed = EXCLUDED.records_exposed
         RETURNING *`,
        [from, to, data.toType, data.relation, data.sensitivity, data.recordsExposed]
      );
      return mapEdge(rows[0]);
    },

    async findOneAndDelete({ from, to }) {
      const { rows } = await pool.query(
        `DELETE FROM access_edges WHERE from_node = $1 AND to_node = $2 RETURNING *`,
        [from, to]
      );
      return mapEdge(rows[0]);
    },
  };

  const VaultToken = {
    async bulkWrite(ops = []) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        for (const op of ops) {
          const u = op.updateOne;
          if (!u) continue;
          await client.query(
            `INSERT INTO vault_tokens (employee_id, type, blind_hash, meta_enc)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (employee_id, blind_hash) DO UPDATE SET
               type = EXCLUDED.type,
               meta_enc = EXCLUDED.meta_enc`,
            [
              u.filter.employeeId,
              u.update.$set.type,
              u.filter.blindHash,
              u.update.$set.metaEnc,
            ]
          );
        }
        await client.query('COMMIT');
        return { ok: 1 };
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    find({ employeeId }) {
      const chain = {
        select() {
          return chain;
        },
        async lean() {
          const { rows } = await pool.query(
            `SELECT employee_id, type, blind_hash, created_at
             FROM vault_tokens
             WHERE employee_id = $1
             ORDER BY created_at DESC`,
            [employeeId]
          );
          return rows.map((r) => ({
            employeeId: r.employee_id,
            type: r.type,
            blindHash: r.blind_hash,
            createdAt: r.created_at,
          }));
        },
      };
      return chain;
    },
  };

  const UserProfile = {
    async findOne({ username }) {
      const { rows } = await pool.query('SELECT * FROM user_profiles WHERE username = $1 LIMIT 1', [username]);
      return mapUserProfile(rows[0]);
    },

    async upsert(profile) {
      const { rows } = await pool.query(
        `INSERT INTO user_profiles (
           username, full_name, account_last4, ifsc_masked, bank_name, branch_name,
           banking_verified, penny_drop_ref, name_match_score, pan_masked, aadhaar_masked,
           phone_masked, account_verified, digilocker_verified, digilocker_name,
           digilocker_docs, digilocker_verified_at, kyc_status, kyc_details_enc, blind_hashes, updated_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16::jsonb, $17, $18, $19, $20::jsonb, NOW())
         ON CONFLICT (username) DO UPDATE SET
           full_name = EXCLUDED.full_name,
           account_last4 = COALESCE(EXCLUDED.account_last4, user_profiles.account_last4),
           ifsc_masked = COALESCE(EXCLUDED.ifsc_masked, user_profiles.ifsc_masked),
           bank_name = COALESCE(EXCLUDED.bank_name, user_profiles.bank_name),
           branch_name = COALESCE(EXCLUDED.branch_name, user_profiles.branch_name),
           banking_verified = EXCLUDED.banking_verified OR user_profiles.banking_verified,
           penny_drop_ref = COALESCE(EXCLUDED.penny_drop_ref, user_profiles.penny_drop_ref),
           name_match_score = COALESCE(EXCLUDED.name_match_score, user_profiles.name_match_score),
           pan_masked = COALESCE(EXCLUDED.pan_masked, user_profiles.pan_masked),
           aadhaar_masked = COALESCE(EXCLUDED.aadhaar_masked, user_profiles.aadhaar_masked),
           phone_masked = COALESCE(EXCLUDED.phone_masked, user_profiles.phone_masked),
           account_verified = EXCLUDED.account_verified OR user_profiles.account_verified,
           digilocker_verified = EXCLUDED.digilocker_verified OR user_profiles.digilocker_verified,
           digilocker_name = COALESCE(EXCLUDED.digilocker_name, user_profiles.digilocker_name),
           digilocker_docs = CASE WHEN jsonb_array_length(EXCLUDED.digilocker_docs) > 0 THEN EXCLUDED.digilocker_docs ELSE user_profiles.digilocker_docs END,
           digilocker_verified_at = COALESCE(EXCLUDED.digilocker_verified_at, user_profiles.digilocker_verified_at),
           kyc_status = EXCLUDED.kyc_status,
           kyc_details_enc = COALESCE(EXCLUDED.kyc_details_enc, user_profiles.kyc_details_enc),
           blind_hashes = EXCLUDED.blind_hashes,
           updated_at = NOW()
         RETURNING *`,
        [
          profile.username,
          profile.fullName,
          profile.accountLast4 || null,
          profile.ifscMasked || null,
          profile.bankName || null,
          profile.branchName || null,
          Boolean(profile.bankingVerified),
          profile.pennyDropRef || null,
          profile.nameMatchScore ?? null,
          profile.panMasked || null,
          profile.aadhaarMasked || null,
          profile.phoneMasked || null,
          Boolean(profile.accountVerified),
          Boolean(profile.digilockerVerified),
          profile.digilockerName || null,
          JSON.stringify(profile.digilockerDocs || []),
          profile.digilockerVerifiedAt || null,
          profile.kycStatus || 'pending',
          profile.kycDetailsEnc || null,
          JSON.stringify(profile.blindHashes || {}),
        ]
      );
      return mapUserProfile(rows[0]);
    },

    async listDirectory() {
      const { rows } = await pool.query(`
        SELECT
          u.username,
          COALESCE(p.full_name, u.full_name, u.username) AS "fullName",
          u.email,
          u.role,
          u.email_verified AS "emailVerified",
          u.mfa_enabled AS "mfaEnabled",
          u.last_login_at AS "lastLoginAt",
          u.created_at AS "createdAt",
          COALESCE(p.kyc_status, 'pending') AS "kycStatus",
          COALESCE(p.account_verified, FALSE) AS "accountVerified",
          COALESCE(p.banking_verified, FALSE) AS "bankingVerified",
          p.bank_name AS "bankName",
          p.branch_name AS "branchName",
          p.penny_drop_ref AS "pennyDropRef",
          p.name_match_score AS "nameMatchScore",
          COALESCE(p.digilocker_verified, FALSE) AS "digilockerVerified",
          p.digilocker_name AS "digilockerName",
          COALESCE(p.digilocker_docs, '[]'::jsonb) AS "digilockerDocs",
          p.account_last4 AS "accountLast4",
          p.ifsc_masked AS "ifscMasked",
          p.pan_masked AS "panMasked",
          p.aadhaar_masked AS "aadhaarMasked",
          p.phone_masked AS "phoneMasked",
          p.updated_at AS "profileUpdatedAt",
          COALESCE(s.risk, 0) AS risk,
          COALESCE(s.findings, '[]'::jsonb) AS findings,
          s.created_at AS "scannedAt"
        FROM users u
        LEFT JOIN user_profiles p ON p.username = u.username
        LEFT JOIN LATERAL (
          SELECT risk, findings, created_at
          FROM scans
          WHERE employee_id = u.username
          ORDER BY created_at DESC
          LIMIT 1
        ) s ON TRUE
        ORDER BY COALESCE(p.updated_at, u.last_login_at, u.created_at) DESC
      `);
      return rows;
    },
  };

  return { User, UserProfile, Scan, Task, Audit, AccessEdge, VaultToken };
}

module.exports = { createPgModels };
