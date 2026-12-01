%% =====================================================================
%  D2D_Hybrid_ECDHE_PQKEM_ZKP_DY_Verkle.m
%  ZKP based secure D2D data exchange + DOLEV-YAO (DY) THREAT-MODEL CHECKS
%
%   * Hybrid key exchange = ECDHE (secp256k1)  +  PQKEM (lattice/LWE KEM)
%   * Final shared secret key = SHA-256( ECDHE secret || PQKEM secret || ctx )
%   * SAME final key is used for AES-256-GCM encryption AND decryption
%   * Mutual ZKP (Fiat-Shamir Schnorr AND-proof) between D1 and D2 replaces
%     the smart contract: each device proves knowledge of its identity key
%     x_Di and its ephemeral key, bound to the whole session context
%   * Key confirmation : HMAC-SHA256 tags under the final key
%   * Successful sessions are stored on a blockchain with a Verkle root
%
%  DOLEV-YAO ADVERSARY MODEL (what the simulated attacker can do)
%     + controls the whole network: intercept, drop, delay, reorder,
%       replay, modify, inject and re-route any message
%     + knows every public value (keys, PQ key/ciphertext, proofs, nonces,
%       IV, ciphertext, tag, ledger contents) and may run its own sessions
%     + may compose / generate messages with its OWN keys
%     - knows NO honest private key (unless compromise is tested: T12)
%     - cannot break the cryptographic primitives (except the explicit
%       quantum scenario of T11, where ECDH is assumed broken)
%
%  THREATS TESTED (13 per-transaction attacks + 2 ledger attacks)
%     T1  Eavesdropping                  T9  Downgrade / PQ-stripping
%     T2  MITM / key substitution        T10 Invalid-point / malleability
%     T3  Impersonation of D1 / D2       T11 Harvest-now-decrypt-later
%     T4  Replay of handshake proofs     T12 Long-term key compromise (PFS)
%     T5  Replay of encrypted data       T13 Message dropping (DoS)
%     T6  Message modification           T14 Ledger record/block tampering
%     T7  Message injection / forgery    T15 Block deletion/reorder/root forgery
%     T8  Reflection attack
%
%  Notation
%     D1 : ephemeral alpha_D1 / A_D1 = alpha_D1*G   identity x_D1 / ID_D1
%     D2 : ephemeral beta_D2  / B_D2 = beta_D2*G    identity x_D2 / ID_D2
%
%  IMPORTANT NOTES
%   - secp256k1 uses java.math.BigInteger (works in every MATLAB release).
%   - PQKEM is an educational toy LWE KEM (no ML-KEM in MATLAB); replace
%     kemKeygen/kemEncaps/kemDecaps with a real ML-KEM-768 for production.
%   - Schnorr ZKP is honest-verifier ZK (Fiat-Shamir, random-oracle model)
%     and is NOT post-quantum.  Identity keys are assumed enrolled/known.
%   - Verkle tree: Pedersen vector commitments over secp256k1; proofs are
%     path witnesses (a real Verkle tree would use KZG/IPA).
%   - rand* functions in the PQ toy are NOT cryptographically secure.
%   - The DY suite adds many EC multiplications: expect roughly 10-30 s
%     extra per transaction.  Set RUN_DY_TEST=false to skip it.
%
%  Requires: MATLAB R2016b+ (local functions in scripts), Java enabled.
%  Run:  >> D2D_Hybrid_ECDHE_PQKEM_ZKP_DY_Verkle
%% =====================================================================
clear; clc; close all;

%% ------------------------- Configuration -----------------------------
N_TX          = 3;      % number of D1 -> D2 data transactions
VERKLE_WIDTH  = 4;      % branching factor of the Verkle tree
PRINT_FULL_PQ = false;  % true = dump the complete PQ key matrices
RUN_DY_TEST   = true;   % true = run the Dolev-Yao attack simulation
messages = { ...
    'Sensor report: temp=27.4C, humidity=61%, node=D1', ...
    'Meter reading: energy=18.92kWh, voltage=229V, node=D1', ...
    'Alert: door-sensor=OPEN, time=22:41:07, node=D1'};

%% ------------------------- DY threat catalogue -----------------------
NT_TX = 13;  NT = 15;
dyId = {'T1','T2','T3','T4','T5','T6','T7','T8','T9','T10','T11','T12','T13','T14','T15'};
dyName = { ...
    'Eavesdropping (passive sniffing)', ...
    'Man-in-the-middle / key substitution', ...
    'Impersonation of D1 / D2', ...
    'Replay of handshake proofs', ...
    'Replay of encrypted data', ...
    'Message modification (tampering)', ...
    'Message injection / forgery', ...
    'Reflection attack', ...
    'Downgrade / PQ-stripping attack', ...
    'Invalid-point / proof malleability', ...
    'Harvest-now-decrypt-later (ECDH broken)', ...
    'Long-term key compromise (fwd secrecy)', ...
    'Handshake message dropping (DoS)', ...
    'Ledger record / block tampering', ...
    'Block deletion / reorder / root forgery'};
dyAttack = { ...
    'Decrypt M3 using only public values / random key', ...
    'Swap A_D1, B_D2 or PQ ciphertext while forwarding proofs', ...
    'Forge ZKP for ID_D1 / ID_D2 with attacker identity key', ...
    'Re-send old proofs in a new session; re-send old M1', ...
    'Re-send (IV,CT,tag) same session, later session, other tx', ...
    'Flip bits in ciphertext, tag, IV and AAD', ...
    'Send ciphertext made with attacker key / random bytes', ...
    'Reflect D1 proof / tag back as if produced by D2', ...
    'Strip PQ part, change protocol label, force ECDHE-only', ...
    'Off-curve point, infinity point, s+n scalar', ...
    'Derive key from ECDHE secret only (PQ secret unknown)', ...
    'Attacker owns x_D1, x_D2 + transcript, tries old key', ...
    'Drop M1 / M2 / M3 so the handshake never completes', ...
    'Modify stored tx record / block field', ...
    'Delete or swap blocks, forge Verkle root in a block'};
dyMit = { ...
    'Key never sent; hybrid ECDHE+PQKEM key; AES-256-GCM confidentiality', ...
    'ZKP challenge binds A_D1, B_D2, PQ key/ciphertext hashes, nonces', ...
    'Schnorr ZKP of identity key x_Di (unforgeable without x_Di)', ...
    'Fresh nonces N1,N2 in challenge + nonce cache + fresh ephemeral keys', ...
    'IV cache + random 96-bit IV + per-session key + tx number in AAD', ...
    'AES-GCM authentication tag covers ciphertext, IV and AAD', ...
    'GCM tag needs the session key which the attacker lacks', ...
    'Domain-separated labels (D1/D2, CONFIRM-D1/D2) + identity-bound proofs', ...
    'Protocol label + PQ hash in context + HMAC key confirmation on transcript', ...
    'On-curve / non-infinity check and scalar range check before verifying', ...
    'Final key needs the PQKEM secret in addition to the ECDHE secret', ...
    'Ephemeral keys per session (PFS); identity keys never used for key derivation', ...
    'Commit only if both proofs + key confirmation + GCM tag succeed (nothing stored)', ...
    'Verkle vector-commitment root + SHA-256 block hash', ...
    'prevHash chaining + block hash covers the Verkle root'};
dyRes     = nan(N_TX, NT_TX);   % 1 = attack blocked, 0 = attack succeeded
ledgerRes = [NaN NaN];

c = secp256k1();                                   % curve parameters
gens = makeGenerators(c, VERKLE_WIDTH);            % Verkle generators G_i

fprintf('==============================================================\n');
fprintf(' ZKP BASED SECURE D2D DATA EXCHANGE + DOLEV-YAO THREAT ANALYSIS\n');
fprintf(' Hybrid ECDHE(secp256k1)+PQKEM | Schnorr ZKP | AES-256-GCM | Verkle chain\n');
fprintf('==============================================================\n');
fprintf('Curve secp256k1 : y^2 = x^3 + 7 (mod p)\n');
fprintf('p  = %s\n', bi2hex(c.p, 64));
fprintf('n  = %s\n', bi2hex(c.n, 64));
fprintf('G  = %s\n\n', compressPoint(c.G));

%% ------------------------- Identity enrollment -----------------------
x_D1  = randScalar(c);  ID_D1 = ecMul(c, x_D1, c.G);    % D1 identity key pair
x_D2  = randScalar(c);  ID_D2 = ecMul(c, x_D2, c.G);    % D2 identity key pair
fprintf('--- [0] IDENTITY ENROLLMENT (long-term keys, registered once) ---\n');
fprintf('D1 identity private key x_D1  : %s\n', bi2hex(x_D1, 64));
fprintf('D1 identity public  key ID_D1 : %s\n', compressPoint(ID_D1));
fprintf('D2 identity private key x_D2  : %s\n', bi2hex(x_D2, 64));
fprintf('D2 identity public  key ID_D2 : %s\n', compressPoint(ID_D2));
fprintf('ID_D1 on curve: %d | ID_D2 on curve: %d\n', onCurve(c,ID_D1), onCurve(c,ID_D2));

%% ------------------------- Blockchain genesis ------------------------
chain = struct('index',0,'prevHash',repmat('0',1,64), ...
    'timestamp',datestr(now,'yyyy-mm-dd HH:MM:SS'), ...
    'txid','GENESIS','verkleRoot',bytes2hex(sha256b(uint8('genesis'))), ...
    'hash','');
chain(1).hash = blockHash(chain(1));
leafVals  = {};     % Verkle leaves (one per successful transaction)
txRecords = {};     % readable transaction records
rejected  = 0;
seenNonce = {};     % D2 nonce cache  (replay protection)
seenIV    = {};     % D2 IV cache     (replay protection)
sr = java.security.SecureRandom();

%% ====================== Transaction loop =============================
for t = 1:N_TX
    fprintf('\n##############################################################\n');
    fprintf('#                    TRANSACTION %d of %d                      #\n', t, N_TX);
    fprintf('##############################################################\n');

    %% ---- Phase 1 : ECDHE key pairs (secp256k1) -----------------------
    alpha_D1 = randScalar(c);                  % D1 ephemeral private key
    A_D1     = ecMul(c, alpha_D1, c.G);        % D1 ephemeral public key
    beta_D2  = randScalar(c);                  % D2 ephemeral private key
    B_D2     = ecMul(c, beta_D2, c.G);         % D2 ephemeral public key

    fprintf('\n--- [1] ECDHE KEY GENERATION (secp256k1, 256-bit) ---\n');
    fprintf('D1 private key alpha_D1 : %s\n', bi2hex(alpha_D1, 64));
    fprintf('D1 public  key A_D1.x   : %s\n', bi2hex(A_D1.x, 64));
    fprintf('D1 public  key A_D1.y   : %s\n', bi2hex(A_D1.y, 64));
    fprintf('D1 public  key (compr.) : %s\n', compressPoint(A_D1));
    fprintf('D2 private key beta_D2  : %s\n', bi2hex(beta_D2, 64));
    fprintf('D2 public  key B_D2.x   : %s\n', bi2hex(B_D2.x, 64));
    fprintf('D2 public  key B_D2.y   : %s\n', bi2hex(B_D2.y, 64));
    fprintf('D2 public  key (compr.) : %s\n', compressPoint(B_D2));
    fprintf('A_D1 on curve: %d | B_D2 on curve: %d\n', onCurve(c,A_D1), onCurve(c,B_D2));

    %% ---- Phase 2 : PQKEM material (D1 = receiver, D2 = encapsulator) -
    [pqPub, pqPriv] = kemKeygen();             % D1 PQ key pair
    [pqCT, pqSS_D2] = kemEncaps(pqPub);        % D2 encapsulates
    pqSS_D1         = kemDecaps(pqPriv, pqCT); % D1 decapsulates
    pubBytes  = typecast(uint16([pqPub.A(:); pqPub.B(:)]), 'uint8');
    privBytes = typecast(int8(pqPriv.S(:)), 'uint8');
    ctBytes   = typecast(uint16([pqCT.u(:); pqCT.v(:)]), 'uint8');

    fprintf('\n--- [2] PQKEM (LWE lattice KEM, q=%d, n=%d, m=%d) ---\n', ...
        pqPub.q, pqPub.n, pqPub.m);
    fprintf('D1 PQ public  key size  : %d bytes | SHA-256 = %s\n', numel(pubBytes), bytes2hex(sha256b(pubBytes)));
    fprintf('D1 PQ private key size  : %d coefficients | SHA-256 = %s\n', numel(privBytes), bytes2hex(sha256b(privBytes)));
    fprintf('D1 PQ private key (first 16 coeffs): %s\n', mat2str(double(pqPriv.S(1:16))'));
    fprintf('D1 PQ public key A(1,1:8)          : %s\n', mat2str(pqPub.A(1,1:8)));
    fprintf('D1 PQ public key B(1,1:8)          : %s\n', mat2str(pqPub.B(1,1:8)));
    if PRINT_FULL_PQ
        disp('PQ public matrix A ='); disp(pqPub.A);
        disp('PQ public matrix B ='); disp(pqPub.B);
        disp('PQ private matrix S ='); disp(pqPriv.S);
    end
    fprintf('D2 PQ ciphertext size   : %d bytes | SHA-256 = %s\n', numel(ctBytes), bytes2hex(sha256b(ctBytes)));

    %% ---- Phase 3 : Mutual Zero-Knowledge Proof -----------------------
    N1 = hex2bytes(bi2hex(java.math.BigInteger(128, sr), 32));   % D1 fresh nonce
    N2 = hex2bytes(bi2hex(java.math.BigInteger(128, sr), 32));   % D2 fresh nonce
    n1hex   = bytes2hex(N1);
    freshN1 = ~any(strcmp(n1hex, seenNonce));                    % D2 replay check
    seenNonce{end+1} = n1hex;                                    %#ok<SAGROW>
    ctx1 = sprintf('TX%d|A_D1=%s|PQPK=%s|N1=%s', t, compressPoint(A_D1), ...
                   bytes2hex(sha256b(pubBytes)), n1hex);
    ctx2 = sprintf('%s|B_D2=%s|PQCT=%s|N2=%s', ctx1, compressPoint(B_D2), ...
                   bytes2hex(sha256b(ctBytes)), bytes2hex(N2));

    fprintf('\n--- [3] ZERO-KNOWLEDGE PROOF BETWEEN D1 AND D2 (Schnorr, Fiat-Shamir) ---\n');
    fprintf('Nonce N1 (D1) : %s\n', n1hex);
    fprintf('Nonce N2 (D2) : %s\n', bytes2hex(N2));
    fprintf('D2 nonce cache: N1 fresh = %d\n', freshN1);
    fprintf('Session context 1 hash : %s\n', bytes2hex(sha256b(uint8(ctx1))));
    fprintf('Session context 2 hash : %s\n', bytes2hex(sha256b(uint8(ctx2))));

    % M1 : D1 -> D2  (D1 proves knowledge of x_D1 and alpha_D1)
    proof1 = zkpProve(c, x_D1, alpha_D1, ID_D1, A_D1, ctx1, 'D1');
    fprintf('\n[M1] D1 -> D2 : proof of knowledge of (x_D1, alpha_D1)\n');
    fprintf('  Commitment R1 : %s\n', compressPoint(proof1.R1));
    fprintf('  Commitment R2 : %s\n', compressPoint(proof1.R2));
    fprintf('  Challenge  e  : %s\n', bi2hex(proof1.e, 64));
    fprintf('  Response  s1  : %s\n', bi2hex(proof1.s1, 64));
    fprintf('  Response  s2  : %s\n', bi2hex(proof1.s2, 64));
    zkp1ok = zkpVerify(c, proof1, ID_D1, A_D1, ctx1, 'D1') && freshN1;
    fprintf('  D2 verifies  s*G = R + e*P  (both relations) : %d\n', zkp1ok);

    % M2 : D2 -> D1  (D2 proves knowledge of x_D2 and beta_D2)
    proof2 = zkpProve(c, x_D2, beta_D2, ID_D2, B_D2, ctx2, 'D2');
    fprintf('\n[M2] D2 -> D1 : proof of knowledge of (x_D2, beta_D2)\n');
    fprintf('  Commitment R1 : %s\n', compressPoint(proof2.R1));
    fprintf('  Commitment R2 : %s\n', compressPoint(proof2.R2));
    fprintf('  Challenge  e  : %s\n', bi2hex(proof2.e, 64));
    fprintf('  Response  s1  : %s\n', bi2hex(proof2.s1, 64));
    fprintf('  Response  s2  : %s\n', bi2hex(proof2.s2, 64));
    zkp2ok = zkpVerify(c, proof2, ID_D2, B_D2, ctx2, 'D2');
    fprintf('  D1 verifies  s*G = R + e*P  (both relations) : %d\n', zkp2ok);
    fprintf('Mutual authentication (D1 and D2 both verified) : %d\n', zkp1ok && zkp2ok);

    if ~(zkp1ok && zkp2ok)
        rejected = rejected + 1;
        fprintf('\n>> Transaction %d REJECTED (ZKP failed) - session aborted.\n', t);
        continue;
    end

    %% ---- Phase 4 : ECDHE shared secret -------------------------------
    Z_D1 = ecMul(c, alpha_D1, B_D2);           % alpha_D1 * B_D2
    Z_D2 = ecMul(c, beta_D2,  A_D1);           % beta_D2  * A_D1
    ecdhe_D1 = hex2bytes(bi2hex(Z_D1.x, 64));
    ecdhe_D2 = hex2bytes(bi2hex(Z_D2.x, 64));
    fprintf('\n--- [4] ECDHE SHARED SECRET ---\n');
    fprintf('D1: x(alpha_D1*B_D2) = %s\n', bytes2hex(ecdhe_D1));
    fprintf('D2: x(beta_D2*A_D1)  = %s\n', bytes2hex(ecdhe_D2));
    fprintf('ECDHE secrets equal  : %d\n', isequal(ecdhe_D1, ecdhe_D2));

    %% ---- Phase 5 : PQKEM shared secret -------------------------------
    fprintf('\n--- [5] PQKEM SHARED SECRET ---\n');
    fprintf('PQKEM secret D1 (decaps): %s\n', bytes2hex(pqSS_D1));
    fprintf('PQKEM secret D2 (encaps): %s\n', bytes2hex(pqSS_D2));
    fprintf('PQKEM secrets equal     : %d\n', isequal(pqSS_D1, pqSS_D2));

    %% ---- Phase 6 : Hybrid final secret key ---------------------------
    ctx = [uint8('HYBRID-ECDHE-PQKEM-ZKP-v1|'), sha256b(uint8(ctx2))];
    finalKey_D1 = sha256b([ecdhe_D1, pqSS_D1(:)', ctx]);
    finalKey_D2 = sha256b([ecdhe_D2, pqSS_D2(:)', ctx]);
    fprintf('\n--- [6] HYBRID FINAL SECRET KEY  K = SHA256(ECDHE || PQKEM || ctx) ---\n');
    fprintf('Final secret key D1 (SS_D1) : %s\n', bytes2hex(finalKey_D1));
    fprintf('Final secret key D2 (SS_D2) : %s\n', bytes2hex(finalKey_D2));
    keysMatch = isequal(finalKey_D1, finalKey_D2);
    fprintf('Final keys equal            : %d\n', keysMatch);

    %% ---- Phase 7 : Key confirmation (HMAC-SHA256) --------------------
    transcript = sha256b(uint8([ctx2 '|' bytes2hex(proof1.e) '|' bytes2hex(proof2.e)]));
    tagD1 = hmacSha256(finalKey_D1, [uint8('CONFIRM-D1|'), transcript]);   % sent to D2
    tagD2 = hmacSha256(finalKey_D2, [uint8('CONFIRM-D2|'), transcript]);   % sent to D1
    chkAtD2 = isequal(tagD1, hmacSha256(finalKey_D2, [uint8('CONFIRM-D1|'), transcript]));
    chkAtD1 = isequal(tagD2, hmacSha256(finalKey_D1, [uint8('CONFIRM-D2|'), transcript]));
    confirmOK = chkAtD1 && chkAtD2;
    fprintf('\n--- [7] KEY CONFIRMATION (HMAC-SHA256) ---\n');
    fprintf('Tag D1 -> D2 : %s | verified at D2 : %d\n', bytes2hex(tagD1), chkAtD2);
    fprintf('Tag D2 -> D1 : %s | verified at D1 : %d\n', bytes2hex(tagD2), chkAtD1);

    %% ---- Phase 8 : AES-256-GCM encryption (D1) -----------------------
    plaintext = uint8(messages{mod(t-1, numel(messages)) + 1});
    iv  = hex2bytes(bi2hex(java.math.BigInteger(96, sr), 24));
    aad = uint8(sprintf('D1->D2|tx%d', t));
    encKey = finalKey_D1;                       % encryption key
    [ctAES, ~] = aesGcm(1, encKey, iv, aad, plaintext);
    cipherText = ctAES(1:end-16);
    tag        = ctAES(end-15:end);
    fprintf('\n--- [8] AES-256-GCM ENCRYPTION AT D1 ---\n');
    fprintf('Plaintext        : %s\n', char(plaintext));
    fprintf('Plaintext (hex)  : %s\n', bytes2hex(plaintext));
    fprintf('Encryption key   : %s\n', bytes2hex(encKey));
    fprintf('IV / nonce       : %s\n', bytes2hex(iv));
    fprintf('AAD              : %s\n', char(aad));
    fprintf('Ciphertext (hex) : %s\n', bytes2hex(cipherText));
    fprintf('GCM tag (hex)    : %s\n', bytes2hex(tag));
    fprintf('>> D1 sends (IV, ciphertext, tag) to D2\n');

    %% ---- Phase 9 : AES-256-GCM decryption (D2) -----------------------
    decKey = finalKey_D2;                       % decryption key (same key)
    [decrypted, decOK] = aesGcm(2, decKey, iv, aad, ctAES);
    freshIV = ~any(strcmp(bytes2hex(iv), seenIV));        % D2 IV replay cache
    if decOK, seenIV{end+1} = bytes2hex(iv); end          %#ok<SAGROW>
    fprintf('\n--- [9] AES-256-GCM DECRYPTION AT D2 ---\n');
    fprintf('Decryption key   : %s\n', bytes2hex(decKey));
    fprintf('Encryption key == Decryption key : %d\n', isequal(encKey, decKey));
    fprintf('IV fresh (not in D2 replay cache): %d\n', freshIV);
    if decOK
        fprintf('Tag verified     : 1\n');
        fprintf('Decrypted (hex)  : %s\n', bytes2hex(decrypted));
        fprintf('Decrypted text   : %s\n', char(decrypted));
        fprintf('Decrypted == original : %d\n', isequal(decrypted, plaintext));
    else
        fprintf('Tag verified     : 0  (decryption FAILED)\n');
    end

    %% ---- Phase 10 : ZKP session record (replaces smart contract) -----
    sess.id           = bytes2hex(sha256b(uint8(ctx2)));
    sess.id           = sess.id(1:16);
    sess.zkpD1Hash    = bytes2hex(sha256b(uint8(zkpString(proof1))));
    sess.zkpD2Hash    = bytes2hex(sha256b(uint8(zkpString(proof2))));
    sess.keyFingerprint = bytes2hex(sha256b(finalKey_D1));      % hash only, never the key
    sess.messageHash  = bytes2hex(sha256b(plaintext));
    sess.cipherHash   = bytes2hex(sha256b([iv, cipherText, tag]));
    cond1 = zkp1ok && zkp2ok;                                   % mutual ZKP verified
    cond2 = keysMatch && confirmOK;                             % same key + confirmation
    cond3 = decOK && freshIV;                                   % GCM tag ok and IV fresh
    cond4 = decOK && strcmp(bytes2hex(sha256b(decrypted)), sess.messageHash);
    if sessionDecision(zkp1ok, zkp2ok, keysMatch, confirmOK, cond3, cond4)
        sess.status = 'ACCEPTED';
    else
        sess.status = 'REJECTED';
    end
    sess.hash = bytes2hex(sha256b(uint8(strjoin({sess.id, sess.zkpD1Hash, ...
        sess.zkpD2Hash, sess.keyFingerprint, sess.messageHash, ...
        sess.cipherHash, sess.status}, '|'))));

    fprintf('\n--- [10] ZKP SESSION RECORD (replaces the smart contract) ---\n');
    fprintf('Session ID            : %s\n', sess.id);
    fprintf('D1 identity key ID_D1 : %s\n', compressPoint(ID_D1));
    fprintf('D2 identity key ID_D2 : %s\n', compressPoint(ID_D2));
    fprintf('ZKP D1 proof hash     : %s\n', sess.zkpD1Hash);
    fprintf('ZKP D2 proof hash     : %s\n', sess.zkpD2Hash);
    fprintf('Key fingerprint       : %s\n', sess.keyFingerprint);
    fprintf('Message hash          : %s\n', sess.messageHash);
    fprintf('Cipher hash           : %s\n', sess.cipherHash);
    fprintf('Check 1 mutual ZKP verified         -> %d\n', cond1);
    fprintf('Check 2 same key + key confirmation -> %d\n', cond2);
    fprintf('Check 3 AES-GCM tag verified + fresh IV -> %d\n', cond3);
    fprintf('Check 4 SHA-256(decrypted) == hash  -> %d\n', cond4);
    fprintf('Session status        : %s\n', sess.status);
    fprintf('Session hash          : %s\n', sess.hash);

    %% ---- Phase 11 : Dolev-Yao threat-model attack simulation ---------
    if RUN_DY_TEST
        fprintf('\n--- [11] DOLEV-YAO THREAT MODEL : ATTACK SIMULATION (tx %d) ---\n', t);
        fprintf('Adversary controls the channel and knows all public values, but holds\n');
        fprintf('no honest private key.  "attack succeeded: 0" means the attack FAILED.\n');
        dyRow = nan(1, NT_TX);

        % ---- attacker key material (attacker runs its own keys) --------
        xM = randScalar(c);  aM = randScalar(c);  bM = randScalar(c);
        A_M = ecMul(c, aM, c.G);   B_M = ecMul(c, bM, c.G);
        ctx1M = sprintf('TX%d|A_D1=%s|PQPK=%s|N1=%s', t, compressPoint(A_M), ...
                        bytes2hex(sha256b(pubBytes)), n1hex);
        ctx2M = sprintf('%s|B_D2=%s|PQCT=%s|N2=%s', ctx1, compressPoint(B_M), ...
                        bytes2hex(sha256b(ctBytes)), bytes2hex(N2));

        % ---- T1 eavesdropping ------------------------------------------
        pubView = [uint8(compressPoint(A_D1)), uint8(compressPoint(B_D2)), ...
                   pubBytes(:)', ctBytes(:)', iv(:)'];
        guess1  = sha256b(pubView);                                   % key guessed from public data
        guess2  = hex2bytes(bi2hex(java.math.BigInteger(256, sr), 64));
        [~, okG1] = aesGcm(2, guess1, iv, aad, ctAES);
        [~, okG2] = aesGcm(2, guess2, iv, aad, ctAES);
        dyRow(1) = ~okG1 && ~okG2;
        dyLine(dyId{1}, dyName{1}, dyRow(1));

        % ---- T2 MITM / key substitution ---------------------------------
        m1 = zkpVerify(c, proof1, ID_D1, A_M, ctx1M, 'D1');          % A_D1 replaced by A_M
        m2 = zkpVerify(c, proof2, ID_D2, B_M, ctx2M, 'D2');          % B_D2 replaced by B_M
        [pqCT2, ~] = kemEncaps(pqPub);                                % PQ ciphertext swapped
        ct2Bytes = typecast(uint16([pqCT2.u(:); pqCT2.v(:)]), 'uint8');
        ctx2P = sprintf('%s|B_D2=%s|PQCT=%s|N2=%s', ctx1, compressPoint(B_D2), ...
                        bytes2hex(sha256b(ct2Bytes)), bytes2hex(N2));
        m3 = zkpVerify(c, proof2, ID_D2, B_D2, ctx2P, 'D2');
        dyRow(2) = ~m1 && ~m2 && ~m3;
        dyLine(dyId{2}, dyName{2}, dyRow(2));

        % ---- T3 impersonation ---------------------------------------------
        pf1 = zkpProve(c, xM, aM, ID_D1, A_M, ctx1M, 'D1');          % attacker pretends to be D1
        pf2 = zkpProve(c, xM, bM, ID_D2, B_M, ctx2M, 'D2');          % attacker pretends to be D2
        imp1 = zkpVerify(c, pf1, ID_D1, A_M, ctx1M, 'D1');
        imp2 = zkpVerify(c, pf2, ID_D2, B_M, ctx2M, 'D2');
        dyRow(3) = ~imp1 && ~imp2;
        dyLine(dyId{3}, dyName{3}, dyRow(3));

        % ---- T4 replay of handshake proofs ----------------------------------
        ctxR1 = sprintf('TX%d|A_D1=%s|PQPK=%s|N1=%s', t+1, compressPoint(A_D1), ...
                  bytes2hex(sha256b(pubBytes)), bytes2hex(hex2bytes(bi2hex(java.math.BigInteger(128, sr), 32))));
        ctxR2 = sprintf('%s|B_D2=%s|PQCT=%s|N2=%s', ctxR1, compressPoint(B_D2), ...
                  bytes2hex(sha256b(ctBytes)), bytes2hex(hex2bytes(bi2hex(java.math.BigInteger(128, sr), 32))));
        rp1 = zkpVerify(c, proof1, ID_D1, A_D1, ctxR1, 'D1');         % old M1 proof, new session
        rp2 = zkpVerify(c, proof2, ID_D2, B_D2, ctxR2, 'D2');         % old M2 proof, new session
        replayedM1Fresh = ~any(strcmp(n1hex, seenNonce));             % whole M1 re-sent: N1 already cached
        dyRow(4) = ~rp1 && ~rp2 && ~replayedM1Fresh;
        dyLine(dyId{4}, dyName{4}, dyRow(4));

        % ---- T5 replay of encrypted data -------------------------------------
        replayFresh = ~any(strcmp(bytes2hex(iv), seenIV));            % same-session replay
        keyOther = hex2bytes(bi2hex(java.math.BigInteger(256, sr), 64));  % a later session has another key
        [~, okX] = aesGcm(2, keyOther, iv, aad, ctAES);               % later-session replay
        aadOther = uint8(sprintf('D1->D2|tx%d', t+1));
        [~, okY] = aesGcm(2, finalKey_D2, iv, aadOther, ctAES);       % other transaction number
        dyRow(5) = ~replayFresh && ~okX && ~okY;
        dyLine(dyId{5}, dyName{5}, dyRow(5));

        % ---- T6 message modification -----------------------------------------
        ctBit = ctAES;  ctBit(1)   = bitxor(ctBit(1),   uint8(1));    % ciphertext bit flip
        tgBit = ctAES;  tgBit(end) = bitxor(tgBit(end), uint8(1));    % tag bit flip
        ivBit = iv;     ivBit(1)   = bitxor(ivBit(1),   uint8(1));    % IV bit flip
        aadBad = uint8('D1->D2|tx999');                               % AAD modified
        [~, okT1] = aesGcm(2, finalKey_D2, iv,    aad,    ctBit);
        [~, okT2] = aesGcm(2, finalKey_D2, iv,    aad,    tgBit);
        [~, okT3] = aesGcm(2, finalKey_D2, ivBit, aad,    ctAES);
        [~, okT4] = aesGcm(2, finalKey_D2, iv,    aadBad, ctAES);
        dyRow(6) = ~okT1 && ~okT2 && ~okT3 && ~okT4;
        dyLine(dyId{6}, dyName{6}, dyRow(6));

        % ---- T7 injection / forgery ------------------------------------------
        keyM = hex2bytes(bi2hex(java.math.BigInteger(256, sr), 64));
        ivM  = hex2bytes(bi2hex(java.math.BigInteger(96, sr), 24));
        [forged, ~] = aesGcm(1, keyM, ivM, aad, uint8('Alert: FORGED command from attacker'));
        [~, okF1] = aesGcm(2, finalKey_D2, ivM, aad, forged);
        rb = uint8(randi([0 255], 1, numel(ctAES)));                  % random injected bytes
        [~, okF2] = aesGcm(2, finalKey_D2, iv, aad, rb);
        dyRow(7) = ~okF1 && ~okF2;
        dyLine(dyId{7}, dyName{7}, dyRow(7));

        % ---- T8 reflection ----------------------------------------------------
        rf1 = zkpVerify(c, proof1, ID_D2, B_D2, ctx2, 'D2');          % D1 proof reflected as D2's
        rf2 = zkpVerify(c, proof2, ID_D1, A_D1, ctx1, 'D1');          % D2 proof reflected as D1's
        rfTag = isequal(tagD1, hmacSha256(finalKey_D1, [uint8('CONFIRM-D2|'), transcript]));
        dyRow(8) = ~rf1 && ~rf2 && ~rfTag;
        dyLine(dyId{8}, dyName{8}, dyRow(8));

        % ---- T9 downgrade / PQ-stripping -----------------------------------------
        keyDown = sha256b([ecdhe_D2, uint8('NO-PQ'), ctx]);           % D2 forced to ECDHE-only
        tagDown = hmacSha256(keyDown, [uint8('CONFIRM-D2|'), transcript]);
        okDown  = isequal(tagDown, hmacSha256(finalKey_D1, [uint8('CONFIRM-D2|'), transcript]));
        keyV0   = sha256b([ecdhe_D2, pqSS_D2(:)', uint8('HYBRID-ECDHE-v0|'), sha256b(uint8(ctx2))]);
        okV0    = isequal(keyV0, finalKey_D1);                        % protocol label changed
        ctx1Strip = sprintf('TX%d|A_D1=%s|PQPK=%s|N1=%s', t, compressPoint(A_D1), 'none', n1hex);
        okStrip = zkpVerify(c, proof1, ID_D1, A_D1, ctx1Strip, 'D1'); % PQ public key removed from M1
        dyRow(9) = ~okDown && ~okV0 && ~okStrip;
        dyLine(dyId{9}, dyName{9}, dyRow(9));

        % ---- T10 invalid point / malleability ------------------------------------
        A_bad  = struct('x', A_D1.x, 'y', A_D1.y.add(java.math.BigInteger.ONE).mod(c.p), 'inf', false);
        A_inf  = struct('x', [], 'y', [], 'inf', true);
        pMall  = proof1;  pMall.s1 = proof1.s1.add(c.n);              % s + n (same value mod n)
        ib1 = zkpVerify(c, proof1, ID_D1, A_bad, ctx1, 'D1');
        ib2 = zkpVerify(c, proof1, ID_D1, A_inf, ctx1, 'D1');
        ib3 = zkpVerify(c, pMall,  ID_D1, A_D1,  ctx1, 'D1');
        dyRow(10) = ~onCurve(c, A_bad) && ~ib1 && ~ib2 && ~ib3;
        dyLine(dyId{10}, dyName{10}, dyRow(10));

        % ---- T11 harvest-now-decrypt-later (ECDH broken later) ---------------------
        keyQ1 = sha256b([ecdhe_D1, ctx]);                             % ECDHE secret only
        keyQ2 = sha256b([ecdhe_D1, uint8(zeros(1,32)), ctx]);         % ECDHE + guessed PQ secret
        [~, okQ1] = aesGcm(2, keyQ1, iv, aad, ctAES);
        [~, okQ2] = aesGcm(2, keyQ2, iv, aad, ctAES);
        dyRow(11) = ~okQ1 && ~okQ2;
        dyLine(dyId{11}, dyName{11}, dyRow(11));

        % ---- T12 long-term identity-key compromise (forward secrecy) -----------------
        Zs   = ecMul(c, x_D1, ID_D2);                                 % static-static DH from stolen keys
        sBytes = hex2bytes(bi2hex(Zs.x, 64));
        keyL1 = sha256b([sBytes, ctx]);
        keyL2 = sha256b([sBytes, uint8(zeros(1,32)), ctx]);
        [~, okL1] = aesGcm(2, keyL1, iv, aad, ctAES);
        [~, okL2] = aesGcm(2, keyL2, iv, aad, ctAES);
        dyRow(12) = ~okL1 && ~okL2;
        dyLine(dyId{12}, dyName{12}, dyRow(12));

        % ---- T13 message dropping ------------------------------------------------------
        dropM1 = sessionDecision(false, false, false, false, false, false);
        dropM2 = sessionDecision(zkp1ok, false, false, false, false, false);
        dropM3 = sessionDecision(zkp1ok, zkp2ok, keysMatch, false, cond3, cond4);
        dyRow(13) = ~dropM1 && ~dropM2 && ~dropM3;
        dyLine(dyId{13}, dyName{13}, dyRow(13));

        dyRes(t, :) = dyRow;
        fprintf('Attacks blocked in this transaction : %d of %d\n', sum(dyRow == 1), NT_TX);
    end

    %% ---- Phase 12 : Store successful transaction on blockchain -------
    if ~strcmp(sess.status, 'ACCEPTED')
        rejected = rejected + 1;
        fprintf('\n>> Transaction %d REJECTED - not stored on the blockchain.\n', t);
        continue;
    end
    txid   = sprintf('TX%03d-%s', t, sess.id(1:8));
    record = sprintf('%s|%s|%s|%s', txid, sess.hash, sess.cipherHash, sess.status);
    txRecords{end+1} = record;                                   %#ok<SAGROW>
    leafVals{end+1}  = hashToScalar(c, uint8(record));           %#ok<SAGROW>

    V = verkleBuild(c, leafVals, VERKLE_WIDTH, gens);            % update Verkle tree
    blk.index      = chain(end).index + 1;
    blk.prevHash   = chain(end).hash;
    blk.timestamp  = datestr(now, 'yyyy-mm-dd HH:MM:SS');
    blk.txid       = txid;
    blk.verkleRoot = V.rootHex;
    blk.hash       = '';
    blk.hash       = blockHash(blk);
    chain(end+1)   = blk;                                        %#ok<SAGROW>

    fprintf('\n--- [12] TRANSACTION STORED IN BLOCKCHAIN ---\n');
    fprintf('Transaction ID : %s\n', txid);
    fprintf('Block index    : %d\n', blk.index);
    fprintf('Previous hash  : %s\n', blk.prevHash);
    fprintf('Verkle root    : %s\n', blk.verkleRoot);
    fprintf('Block hash     : %s\n', blk.hash);
end

%% ====================== Verkle tree details ==========================
fprintf('\n\n==============================================================\n');
fprintf(' VERKLE TREE DETAILS (width = %d, Pedersen vector commitments)\n', VERKLE_WIDTH);
fprintf('==============================================================\n');
if isempty(leafVals)
    fprintf('No successful transactions - Verkle tree is empty.\n');
    return;
end
V = verkleBuild(c, leafVals, VERKLE_WIDTH, gens);
fprintf('Number of leaves (transactions) : %d\n', numel(leafVals));
fprintf('Tree depth (commitment levels)  : %d\n', numel(V.levels));
for i = 1:numel(leafVals)
    fprintf('Leaf %d value = H(tx record) mod n : %s\n', i, bi2hex(leafVals{i}, 64));
    fprintf('        record : %s\n', txRecords{i});
end
for l = 1:numel(V.levels)
    L = V.levels{l};
    fprintf('\n-- Level %d (children -> commitments) --\n', l);
    for g = 1:numel(L.comms)
        fprintf('Node %d.%d  commitment C = sum(v_i*G_i) : %s\n', l, g, compressPoint(L.comms{g}));
        fprintf('           node value  H(C) mod n      : %s\n', bi2hex(L.nodeVals{g}, 64));
    end
end
fprintf('\nVERKLE ROOT COMMITMENT : %s\n', V.rootHex);

%% ----------------------- Verkle proofs --------------------------------
fprintf('\n-- Verkle membership proofs (path witness) --\n');
for i = 1:numel(leafVals)
    pr = verkleProof(c, V, i-1, VERKLE_WIDTH);
    ok = verkleVerify(c, leafVals{i}, pr, gens, V.rootHex);
    fprintf('Leaf %d (%s): proof levels = %d, verification = %d\n', ...
        i, chain(i+1).txid, numel(pr), ok);
end
tampered = hashToScalar(c, uint8([txRecords{1} 'X']));
pr = verkleProof(c, V, 0, VERKLE_WIDTH);
fprintf('Tampered leaf 1 verification (must be 0) : %d\n', ...
    verkleVerify(c, tampered, pr, gens, V.rootHex));

%% ======================= Blockchain storage ===========================
fprintf('\n\n==============================================================\n');
fprintf(' BLOCKCHAIN STORAGE DETAILS\n');
fprintf('==============================================================\n');
for i = 1:numel(chain)
    b = chain(i);
    fprintf('\n[ BLOCK %d ]\n', b.index);
    fprintf('  Timestamp    : %s\n', b.timestamp);
    fprintf('  Transaction  : %s\n', b.txid);
    fprintf('  Previous hash: %s\n', b.prevHash);
    fprintf('  Verkle root  : %s\n', b.verkleRoot);
    fprintf('  Block hash   : %s\n', b.hash);
    if i < numel(chain), fprintf('        |\n        v\n'); end
end
valid = chainValid(chain);
fprintf('\nChain length          : %d blocks (incl. genesis)\n', numel(chain));
fprintf('Successful / rejected : %d / %d\n', numel(leafVals), rejected);
fprintf('Latest Verkle root matches last block : %d\n', strcmp(V.rootHex, chain(end).verkleRoot));
fprintf('Blockchain integrity valid            : %d\n', valid);

%% ===================== DY ledger attack simulation ====================
if RUN_DY_TEST
    fprintf('\n\n==============================================================\n');
    fprintf(' DOLEV-YAO THREAT MODEL : LEDGER ATTACKS (T14, T15)\n');
    fprintf('==============================================================\n');
    % T14 : modify a stored record / block field
    tamperedLeaf = hashToScalar(c, uint8([txRecords{1} 'X']));
    prT   = verkleProof(c, V, 0, VERKLE_WIDTH);
    t14a  = ~verkleVerify(c, tamperedLeaf, prT, gens, V.rootHex);     % altered record vs Verkle root
    chainT = chain;  chainT(2).txid = 'TX999-FORGED';                  % altered block field
    t14b  = ~chainValid(chainT);
    ledgerRes(1) = double(t14a && t14b);
    dyLine(dyId{14}, dyName{14}, ledgerRes(1) == 1);

    % T15 : delete / reorder blocks, forge the Verkle root of a block
    chainF = chain;  chainF(end).verkleRoot = bytes2hex(sha256b(uint8('forged-root')));
    t15c = ~chainValid(chainF);                                        % block hash no longer matches
    t15d = ~strcmp(V.rootHex, chainF(end).verkleRoot);                 % root differs from the commitment
    t15ok = t15c && t15d;
    if numel(chain) >= 3
        chainD = chain([1 3:end]);                                     % block 2 deleted
        chainR = chain([1 3 2 4:end]);                                 % blocks 2 and 3 swapped
        t15ok = t15ok && ~chainValid(chainD) && ~chainValid(chainR);
    end
    ledgerRes(2) = double(t15ok);
    dyLine(dyId{15}, dyName{15}, ledgerRes(2) == 1);
end

%% ====================== DY threat summary ============================
if RUN_DY_TEST
    rate = nan(1, NT);  nBlk = zeros(1, NT);  nTot = zeros(1, NT);
    for k = 1:NT
        if k <= NT_TX
            col = dyRes(:, k);
            nTot(k) = sum(~isnan(col));
            nBlk(k) = sum(col == 1);
        else
            nTot(k) = double(~isnan(ledgerRes(k - NT_TX)));
            nBlk(k) = double(ledgerRes(k - NT_TX) == 1);
        end
        if nTot(k) > 0, rate(k) = 100 * nBlk(k) / nTot(k); end
    end

    fprintf('\n\n==============================================================\n');
    fprintf(' DOLEV-YAO THREAT MODEL : RESULT TABLE\n');
    fprintf('==============================================================\n');
    fprintf('%-4s %-42s %-9s %s\n', 'ID', 'Threat', 'Blocked', 'Attack simulated');
    for k = 1:NT
        fprintf('%-4s %-42s %2d/%-2d     %s\n', dyId{k}, dyName{k}, nBlk(k), nTot(k), dyAttack{k});
    end

    fprintf('\n\n==============================================================\n');
    fprintf(' LIST A : THREATS MITIGATED BY THE PROPOSED PROTOCOL\n');
    fprintf('==============================================================\n');
    cnt = 0;
    for k = 1:NT
        if ~isnan(rate(k)) && rate(k) == 100
            cnt = cnt + 1;
            if k == 13, tagTxt = 'CONTAINED'; else, tagTxt = 'MITIGATED'; end
            fprintf('%2d. [%s] %s %s\n    How: %s\n', cnt, tagTxt, dyId{k}, dyName{k}, dyMit{k});
        end
    end
    fprintf('\nThreats fully blocked in simulation : %d of %d\n', cnt, NT);
    notBlocked = find(isnan(rate) | rate < 100);
    if ~isempty(notBlocked)
        fprintf('*** NOT fully blocked / not tested : %s\n', strjoin(dyId(notBlocked), ', '));
    end

    fprintf('\n\n==============================================================\n');
    fprintf(' LIST B : RESIDUAL RISKS (NOT removed by this protocol)\n');
    fprintf('==============================================================\n');
    fprintf(' 1. Availability: dropping or flooding messages cannot be prevented by\n');
    fprintf('    cryptography (T13 is only CONTAINED: no key is accepted, nothing is stored).\n');
    fprintf(' 2. Privacy / linkability: static identity keys ID_D1, ID_D2 are visible, so\n');
    fprintf('    sessions of one device can be linked.\n');
    fprintf(' 3. Active quantum adversary: Schnorr ZKP, ECDHE and Pedersen/Verkle commitments\n');
    fprintf('    rely on the discrete-log problem (only the PQKEM part is quantum-resistant).\n');
    fprintf(' 4. Identity-key compromise: the thief can impersonate that device until the key\n');
    fprintf('    is revoked (no revocation registry in this simulation).\n');
    fprintf(' 5. Endpoint attacks: malware, side channels and fault attacks; the BigInteger\n');
    fprintf('    ECC code and the toy LWE KEM are simulation-grade, not constant-time.\n');
    fprintf(' 6. Trust in enrollment: ID_D1 and ID_D2 must be registered over a trusted path.\n');

    figure('Name', 'Dolev-Yao threat mitigation', 'Color', 'w');
    bar(rate);
    ylim([0 110]);
    set(gca, 'XTick', 1:NT, 'XTickLabel', dyId);
    ylabel('Attacks blocked (%)');
    xlabel('Dolev-Yao threat');
    title('Dolev-Yao attack simulation: blocked attacks per threat');
    grid on;
end
fprintf('\n=== SIMULATION COMPLETE ===\n');

%% =====================================================================
%                          LOCAL FUNCTIONS
%% =====================================================================

% ------------------------- DY helpers ----------------------------------
function dyLine(id, name, blocked)
    if blocked, r = 'BLOCKED'; else, r = '*** NOT BLOCKED ***'; end
    fprintf('  %-4s %-42s attack succeeded: %d -> %s\n', id, name, double(~blocked), r);
end

function ok = sessionDecision(zkp1ok, zkp2ok, keysMatch, confirmOK, gcmOK, hashOK)
% A session is accepted (and stored) only when EVERY step succeeded.
    ok = logical(zkp1ok) && logical(zkp2ok) && logical(keysMatch) && ...
         logical(confirmOK) && logical(gcmOK) && logical(hashOK);
end

function valid = chainValid(chain)
    valid = true;
    for i = 2:numel(chain)
        okLink = strcmp(chain(i).prevHash, chain(i-1).hash);
        okHash = strcmp(chain(i).hash, blockHash(chain(i)));
        valid  = valid && okLink && okHash;
    end
end

% ------------------------- helpers -------------------------------------
function h = sha256b(bytes)
    md = java.security.MessageDigest.getInstance('SHA-256');
    bytes = uint8(bytes(:)');
    md.update(typecast(bytes, 'int8'));
    h = typecast(int8(md.digest()), 'uint8');
    h = h(:)';
end

function t = hmacSha256(key, data)
    mac = javax.crypto.Mac.getInstance('HmacSHA256');
    mac.init(javax.crypto.spec.SecretKeySpec(typecast(uint8(key(:)'), 'int8'), 'HmacSHA256'));
    t = typecast(int8(mac.doFinal(typecast(uint8(data(:)'), 'int8'))), 'uint8');
    t = t(:)';
end

function s = bytes2hex(b)
    b = double(b(:));
    s = lower(reshape(dec2hex(b, 2)', 1, []));
end

function b = hex2bytes(h)
    b = uint8(hex2dec(reshape(h, 2, [])'))';
end

function s = bi2hex(bi, len)
    s = char(bi.toString(16));
    if length(s) < len, s = [repmat('0', 1, len - length(s)) s]; end
end

function h = blockHash(b)
    h = bytes2hex(sha256b(uint8(sprintf('%d|%s|%s|%s|%s', b.index, b.prevHash, ...
        b.timestamp, b.txid, b.verkleRoot))));
end

% ------------------------- secp256k1 -----------------------------------
function c = secp256k1()
    BI = @(h) java.math.BigInteger(h, 16);
    c.p = BI('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F');
    c.n = BI('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
    c.b = java.math.BigInteger('7');
    c.G = struct('x', BI('79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798'), ...
                 'y', BI('483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8'), ...
                 'inf', false);
end

function k = randScalar(c)
    sr = java.security.SecureRandom();
    while true
        k = java.math.BigInteger(256, sr);
        if k.signum() > 0 && k.compareTo(c.n) < 0, return; end
    end
end

function R = ecAdd(c, P, Q)
    if P.inf, R = Q; return; end
    if Q.inf, R = P; return; end
    if P.x.equals(Q.x)
        if ~P.y.equals(Q.y) || P.y.signum() == 0
            R = struct('x', [], 'y', [], 'inf', true); return;
        end
        num = P.x.multiply(P.x).multiply(java.math.BigInteger('3'));
        den = P.y.multiply(java.math.BigInteger('2'));
    else
        num = Q.y.subtract(P.y);
        den = Q.x.subtract(P.x);
    end
    lam = num.multiply(den.mod(c.p).modInverse(c.p)).mod(c.p);
    x3  = lam.multiply(lam).subtract(P.x).subtract(Q.x).mod(c.p);
    y3  = lam.multiply(P.x.subtract(x3)).subtract(P.y).mod(c.p);
    R = struct('x', x3, 'y', y3, 'inf', false);
end

function R = ecMul(c, k, P)
    R = struct('x', [], 'y', [], 'inf', true);
    k = k.mod(c.n);
    for i = k.bitLength()-1 : -1 : 0
        R = ecAdd(c, R, R);
        if k.testBit(i), R = ecAdd(c, R, P); end
    end
end

function ok = onCurve(c, P)
    if P.inf, ok = false; return; end
    lhs = P.y.multiply(P.y).mod(c.p);
    rhs = P.x.multiply(P.x).multiply(P.x).add(c.b).mod(c.p);
    ok = lhs.equals(rhs);
end

function eq = pointEq(P, Q)
    if P.inf || Q.inf
        eq = P.inf && Q.inf;
    else
        eq = P.x.equals(Q.x) && P.y.equals(Q.y);
    end
end

function s = compressPoint(P)
    if P.inf, s = '00'; return; end
    if P.y.testBit(0), pre = '03'; else, pre = '02'; end
    s = [pre bi2hex(P.x, 64)];
end

function k = hashToScalar(c, bytes)
    k = java.math.BigInteger(bytes2hex(sha256b(bytes)), 16).mod(c.n);
end

% ------------------------- Zero-Knowledge Proof ------------------------
% Non-interactive (Fiat-Shamir) Schnorr AND-proof of knowledge of
%    x   with  ID  = x   * G   (long-term identity key)
%    eph with  EPH = eph * G   (ephemeral ECDHE key)
% bound to the session context string ctx.  Nothing about x or eph leaks.
function e = zkpChallenge(c, label, ctx, ID, EPH, R1, R2)
    data = uint8(sprintf('ZKP-SCHNORR-AND|%s|%s|%s|%s|%s|%s', label, ctx, ...
        compressPoint(ID), compressPoint(EPH), compressPoint(R1), compressPoint(R2)));
    e = hashToScalar(c, data);
end

function pr = zkpProve(c, idPriv, ephPriv, ID, EPH, ctx, label)
    r1 = randScalar(c);  r2 = randScalar(c);          % secret blinding nonces
    R1 = ecMul(c, r1, c.G);                           % commitments
    R2 = ecMul(c, r2, c.G);
    e  = zkpChallenge(c, label, ctx, ID, EPH, R1, R2);% Fiat-Shamir challenge
    s1 = r1.add(e.multiply(idPriv)).mod(c.n);         % responses
    s2 = r2.add(e.multiply(ephPriv)).mod(c.n);
    pr = struct('R1', R1, 'R2', R2, 'e', e, 's1', s1, 's2', s2);
end

function ok = zkpVerify(c, pr, ID, EPH, ctx, label)
    ok = false;
    if ~(onCurve(c,ID) && onCurve(c,EPH) && onCurve(c,pr.R1) && onCurve(c,pr.R2))
        return;
    end
    if pr.s1.signum() < 0 || pr.s1.compareTo(c.n) >= 0 || ...
       pr.s2.signum() < 0 || pr.s2.compareTo(c.n) >= 0
        return;
    end
    e    = zkpChallenge(c, label, ctx, ID, EPH, pr.R1, pr.R2);  % recomputed by verifier
    lhs1 = ecMul(c, pr.s1, c.G);                                % s1*G
    rhs1 = ecAdd(c, pr.R1, ecMul(c, e, ID));                    % R1 + e*ID
    lhs2 = ecMul(c, pr.s2, c.G);                                % s2*G
    rhs2 = ecAdd(c, pr.R2, ecMul(c, e, EPH));                   % R2 + e*EPH
    ok = pointEq(lhs1, rhs1) && pointEq(lhs2, rhs2);
end

function s = zkpString(pr)
    s = sprintf('%s|%s|%s|%s|%s', compressPoint(pr.R1), compressPoint(pr.R2), ...
        bi2hex(pr.e, 64), bi2hex(pr.s1, 64), bi2hex(pr.s2, 64));
end

% ------------------------- AES-256-GCM ---------------------------------
% mode 1 = encrypt (data = plaintext  -> out = ciphertext||tag)
% mode 2 = decrypt (data = ciphertext||tag -> out = plaintext)
function [out, ok] = aesGcm(mode, key, iv, aad, data)
    ok = true; out = uint8([]);
    try
        cipher  = javax.crypto.Cipher.getInstance('AES/GCM/NoPadding');
        keySpec = javax.crypto.spec.SecretKeySpec(typecast(uint8(key(:)'), 'int8'), 'AES');
        gcm     = javax.crypto.spec.GCMParameterSpec(128, typecast(uint8(iv(:)'), 'int8'));
        cipher.init(mode, keySpec, gcm);
        cipher.updateAAD(typecast(uint8(aad(:)'), 'int8'));
        res = cipher.doFinal(typecast(uint8(data(:)'), 'int8'));
        out = typecast(int8(res(:)'), 'uint8');
    catch
        ok = false; out = uint8([]);
    end
end

% ------------------------- PQKEM (toy LWE KEM) --------------------------
function [pub, priv] = kemKeygen()
    q = 3329; n = 64; m = 128; L = 256;
    A = randi([0 q-1], m, n);
    S = randi([-1 1], n, L);
    E = randi([-1 1], m, L);
    B = mod(A*S + E, q);
    pub  = struct('A', A, 'B', B, 'q', q, 'n', n, 'm', m, 'L', L);
    priv = struct('S', int8(S));
end

function [ct, ss] = kemEncaps(pub)
    bits = randi([0 1], pub.L, 1);
    r    = randi([0 1], pub.m, 1);
    u = mod(pub.A' * r, pub.q);
    v = mod(pub.B' * r + bits * floor(pub.q/2), pub.q);
    ct = struct('u', u, 'v', v);
    ss = sha256b(bits2bytes(bits));
end

function ss = kemDecaps(priv, ct)
    q = 3329;
    d = mod(ct.v - double(priv.S)' * ct.u, q);
    bits = double(d > q/4 & d < 3*q/4);
    ss = sha256b(bits2bytes(bits));
end

function b = bits2bytes(bits)
    b = uint8(reshape(bits(:), 8, [])' * (2.^(7:-1:0))')';
end

% ------------------------- Verkle tree ---------------------------------
function gens = makeGenerators(c, W)
    gens = cell(1, W);
    for i = 1:W
        k = hashToScalar(c, uint8(sprintf('VERKLE-GENERATOR-%d', i)));
        gens{i} = ecMul(c, k, c.G);
    end
end

function C = vcommit(c, vec, gens)
    C = struct('x', [], 'y', [], 'inf', true);
    for i = 1:numel(vec)
        C = ecAdd(c, C, ecMul(c, vec{i}, gens{i}));
    end
end

function v = hashPoint(c, C)
    v = hashToScalar(c, uint8(compressPoint(C)));
end

function V = verkleBuild(c, leafVals, W, gens)
    zero = java.math.BigInteger.ZERO;
    vals = leafVals;
    V.levels = {};
    while true
        nG = ceil(numel(vals) / W);
        L.children = vals;
        L.comms = cell(1, nG);
        L.nodeVals = cell(1, nG);
        for g = 1:nG
            vec = cell(1, W);
            for i = 1:W
                idx = (g-1)*W + i;
                if idx <= numel(vals), vec{i} = vals{idx}; else, vec{i} = zero; end
            end
            L.comms{g}    = vcommit(c, vec, gens);
            L.nodeVals{g} = hashPoint(c, L.comms{g});
        end
        V.levels{end+1} = L;
        if nG == 1, break; end
        vals = L.nodeVals;
    end
    V.rootComm = V.levels{end}.comms{1};
    V.rootHex  = compressPoint(V.rootComm);
end

function pr = verkleProof(c, V, idx, W) %#ok<INUSL>
    zero = java.math.BigInteger.ZERO;
    pr = cell(1, numel(V.levels));
    for l = 1:numel(V.levels)
        ch  = V.levels{l}.children;
        g   = floor(idx / W);
        pos = mod(idx, W);
        vec = cell(1, W);
        for i = 1:W
            k = g*W + i;
            if k <= numel(ch), vec{i} = ch{k}; else, vec{i} = zero; end
        end
        pr{l} = struct('vec', {vec}, 'pos', pos);
        idx = g;
    end
end

function ok = verkleVerify(c, leafVal, pr, gens, rootHex)
    cur = leafVal;
    C = [];
    for l = 1:numel(pr)
        vec = pr{l}.vec;
        vec{pr{l}.pos + 1} = cur;
        C   = vcommit(c, vec, gens);
        cur = hashPoint(c, C);
    end
    ok = ~isempty(C) && strcmp(compressPoint(C), rootHex);
end
