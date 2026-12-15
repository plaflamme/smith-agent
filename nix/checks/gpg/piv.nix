{ ... }:
{
  nodes.host = {
    home-manager.users.testuser = {
      programs.gpg.enable = true;

      services.smith-agent = {
        enable = true;
        ssh.enable = false;
        gpg.enable = true;
        applets = "piv";
      };
    };
  };

  testScript = ''
    # Provision a virtual PIV card with:
    # - 9C (Signature): ECDSA P-256 (default algorithm) for GPG signing
    # - 9D (Key Management): ECDH P-256 for GPG decryption
    # - 82 (Retired 1): RSA-2048 for GPG signing
    # - 83 (Retired 2): RSA-2048 for GPG decryption
    for slot, alg_args in (
        ("9c", ""),
        ("9d", ""),
        ("82", "--algorithm rsa2048"),
        ("83", "--algorithm rsa2048"),
    ):
        keyroostctl(f"piv key generate --slot {slot} {alg_args} --mgmt-key env:MGMT --yes")
        keyroostctl(
            f"piv cert generate --slot {slot} --subject CN=gpg-piv-{slot} --pin env:PIN --mgmt-key env:MGMT --yes"
        )

    wait_for_agent_sockets(ssh=False, gpg=True)

    # 1. Verify KEYINFO --list exposes all four PIV slots and capture their keygrips.
    keyinfo_out = run_user("gpg-connect-agent --no-autostart 'KEYINFO --list' /bye")
    keygrips = {}
    for line in keyinfo_out.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0] == "S" and parts[1] == "KEYINFO":
            # S KEYINFO <keygrip> T <serial> <idstr> ...
            keygrips[parts[5]] = parts[2]

    for idstr in ("PIV.9C", "PIV.9D", "PIV.82", "PIV.83"):
        assert idstr in keygrips, f"Missing {idstr} in KEYINFO:\n{keyinfo_out}"

    ecc_sign_kg = keygrips["PIV.9C"]
    ecc_enc_kg = keygrips["PIV.9D"]
    rsa_sign_kg = keygrips["PIV.82"]
    rsa_enc_kg = keygrips["PIV.83"]

    # 2. Create OpenPGP certificates bound to the PIV keygrips via gpg --batch --full-generate-key.
    #    This exercises READKEY -- <keygrip> and PKSIGN for self-signatures on both ECDSA P-256 and RSA-2048.
    ecc_params = "\n".join([
        "%no-protection",
        "Key-Type: ECDSA",
        "Key-Curve: nistp256",
        "Key-Usage: cert,sign",
        f"Keygrip: {ecc_sign_kg}",
        "Subkey-Type: ECDH",
        "Subkey-Curve: nistp256",
        "Subkey-Usage: encrypt",
        f"Subkey-Grip: {ecc_enc_kg}",
        "Name-Real: PIV ECC User",
        "Name-Email: piv-ecc@example.com",
        "Expire-Date: 0",
        "%commit",
        "",
    ])
    run_user(f"cat <<'EOF' > {tmp_dir}/ecc-key.batch\n{ecc_params}EOF")
    pinentry.set_responses("123456", "123456", "123456", "123456")
    run_user(f"gpg --batch --no-autostart --expert --full-generate-key {tmp_dir}/ecc-key.batch")

    rsa_params = "\n".join([
        "%no-protection",
        "Key-Type: RSA",
        "Key-Length: 2048",
        "Key-Usage: cert,sign",
        f"Keygrip: {rsa_sign_kg}",
        "Subkey-Type: RSA",
        "Subkey-Length: 2048",
        "Subkey-Usage: encrypt",
        f"Subkey-Grip: {rsa_enc_kg}",
        "Name-Real: PIV RSA User",
        "Name-Email: piv-rsa@example.com",
        "Expire-Date: 0",
        "%commit",
        "",
    ])
    run_user(f"cat <<'EOF' > {tmp_dir}/rsa-key.batch\n{rsa_params}EOF")
    pinentry.set_responses("123456", "123456", "123456", "123456")
    run_user(f"gpg --batch --no-autostart --expert --full-generate-key {tmp_dir}/rsa-key.batch")

    # 3. Verify gpg --list-secret-keys --with-keygrip discovers all PIV keys.
    secret_keys = run_user("gpg --batch --no-autostart --list-secret-keys --with-keygrip")
    for name, kg in (
        ("PIV.9C", ecc_sign_kg),
        ("PIV.9D", ecc_enc_kg),
        ("PIV.82", rsa_sign_kg),
        ("PIV.83", rsa_enc_kg),
    ):
        assert kg in secret_keys, f"Missing {name} keygrip ({kg}) in --list-secret-keys:\n{secret_keys}"

    # 4. ECDSA P-256 detach-sign + verify (and pinentry cancel rejection).
    run_user(f"printf 'hello piv ecdsa signing\n' > {tmp_dir}/payload-ecc")
    pinentry.cancel()
    run_user_fail(
        f"gpg --batch --no-autostart --detach-sign -u piv-ecc@example.com -o {tmp_dir}/payload-ecc.sig {tmp_dir}/payload-ecc"
    )
    pinentry.set_responses("123456")
    run_user(
        f"gpg --batch --no-autostart --detach-sign -u piv-ecc@example.com -o {tmp_dir}/payload-ecc.sig {tmp_dir}/payload-ecc"
    )
    run_user(f"gpg --batch --no-autostart --verify {tmp_dir}/payload-ecc.sig {tmp_dir}/payload-ecc")

    # 5. RSA-2048 detach-sign + verify.
    run_user(f"printf 'hello piv rsa signing\n' > {tmp_dir}/payload-rsa")
    pinentry.set_responses("123456")
    run_user(
        f"gpg --batch --no-autostart --detach-sign -u piv-rsa@example.com -o {tmp_dir}/payload-rsa.sig {tmp_dir}/payload-rsa"
    )
    run_user(f"gpg --batch --no-autostart --verify {tmp_dir}/payload-rsa.sig {tmp_dir}/payload-rsa")

    # 6. ECDH P-256 encrypt + decrypt (PIV.9D).
    run_user(f"printf 'hello piv ecdh decryption\n' > {tmp_dir}/plain-ecc")
    run_user(
        f"gpg --batch --no-autostart --encrypt --trust-model always -r piv-ecc@example.com -o {tmp_dir}/plain-ecc.gpg {tmp_dir}/plain-ecc"
    )
    pinentry.set_responses("123456")
    run_user(f"gpg --batch --no-autostart --decrypt -o {tmp_dir}/dec-ecc {tmp_dir}/plain-ecc.gpg")
    run_user(f"cmp {tmp_dir}/plain-ecc {tmp_dir}/dec-ecc")

    # 7. RSA-2048 encrypt + decrypt (PIV.83).
    run_user(f"printf 'hello piv rsa decryption\n' > {tmp_dir}/plain-rsa")
    run_user(
        f"gpg --batch --no-autostart --encrypt --trust-model always -r piv-rsa@example.com -o {tmp_dir}/plain-rsa.gpg {tmp_dir}/plain-rsa"
    )
    pinentry.set_responses("123456")
    run_user(f"gpg --batch --no-autostart --decrypt -o {tmp_dir}/dec-rsa {tmp_dir}/plain-rsa.gpg")
    run_user(f"cmp {tmp_dir}/plain-rsa {tmp_dir}/dec-rsa")

    # 8. Verify --gpg-piv-slot restricts GPG key discovery to the selected slots.
    #    Stop the socket-activated service first so a standalone smithd can own the card.
    run_user("systemctl --user stop smithd.service")
    scoped_sock = f"{tmp_dir}/scoped-gpg.sock"
    host.succeed(
        f"smithd --gpg-socket {scoped_sock} --applet=piv --gpg-piv-slot 9c,9d "
        f">{tmp_dir}/smithd-scoped.log 2>&1 & echo $! > {tmp_dir}/scoped.pid"
    )
    host.wait_for_file(scoped_sock)
    scoped_keyinfo = host.succeed(
        f"gpg-connect-agent --no-autostart -S {scoped_sock} 'KEYINFO --list' /bye"
    )
    host.succeed(
        f"kill $(cat {tmp_dir}/scoped.pid) && wait $(cat {tmp_dir}/scoped.pid) || true"
    )
    assert "PIV.9C" in scoped_keyinfo and "PIV.9D" in scoped_keyinfo, (
        f"Expected PIV.9C and PIV.9D in scoped KEYINFO:\n{scoped_keyinfo}"
    )
    assert "PIV.82" not in scoped_keyinfo and "PIV.83" not in scoped_keyinfo, (
        f"Unexpected retired slots in scoped KEYINFO:\n{scoped_keyinfo}"
    )
  '';
}
