{ pkgs, ... }:
let
  sshPubKey = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO23Pn1SC+Iz1QgYPfnqK8NMFcFRCJejr5d+EQpf6d361VcKPuIVCbUSjm5bBxR50zbCMSoXkhtquVPA3VWjuCw=";
  pubKeyFile = pkgs.writeText "piv-9a.pub" "${sshPubKey}\n";
in
{
  nodes.host = {
    services.openssh = {
      enable = true;
      settings.PasswordAuthentication = false;
    };

    users.users.testuser.openssh.authorizedKeys.keys = [ sshPubKey ];

    home-manager.users.testuser.services.smith-agent = {
      enable = true;
      ssh.enable = true;
      age.enable = true;
    };

    services.sftcrd.config.piv = {
      slots = {
        # 9A (Authentication): P-256 for SSH auth
        "9a" = {
          key = ''
            -----BEGIN PRIVATE KEY-----
            MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg5tzOZe/oBLnnHOJ1
            LTLhNrRwI+w/nXX4/rihQGF3yl2hRANCAATttz59UgviM9UIGD356ivDTBXBUQiX
            o6+XfhEKX+nd+tVXCj7iFQm1Eo5uWwcUedM2wjEqF5IbarlTwN1Vo7gs
            -----END PRIVATE KEY-----
          '';
          cert = ''
            -----BEGIN CERTIFICATE-----
            MIIBezCCASGgAwIBAgIUNTBafFkeqb+1kmWpCuUDhVdVS+UwCgYIKoZIzj0EAwIw
            EzERMA8GA1UEAwwIdGVzdC1waXYwHhcNMjYxMTI0MjMwNDM5WhcNMzYxMTIxMjMw
            NDM5WjATMREwDwYDVQQDDAh0ZXN0LXBpdjBZMBMGByqGSM49AgEGCCqGSM49AwEH
            A0IABO23Pn1SC+Iz1QgYPfnqK8NMFcFRCJejr5d+EQpf6d361VcKPuIVCbUSjm5b
            BxR50zbCMSoXkhtquVPA3VWjuCyjUzBRMB0GA1UdDgQWBBRnOHvrWtqFSp1ujL4x
            +Wjk7SCDIDAfBgNVHSMEGDAWgBRnOHvrWtqFSp1ujL4x+Wjk7SCDIDAPBgNVHRMB
            Af8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIEPjM+r0cvYZHUm6YJXFTRfFqzeb
            96fGb5GdpsBHbOomAiEA1rwJCJcgVuPoTbkXUnyLBaRG/Wo1/0cFglcwJ7cT2Nc=
            -----END CERTIFICATE-----
          '';
        };

        # 82 (Retired 1): hybrid MLKEM768-P256 with PIN=once (sealed piv-data + Iris)
        "82" = {
          pin_policy = "once";
          touch_policy = "never";
          key = ''
            -----BEGIN PRIVATE KEY-----
            MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgG8AAixnCszIaD1rz
            pg3LrQ286DPi3iMLqVl3MsbqwlmhRANCAATEmsvWswW4pDi40kOAybNzyKwmRPai
            RJivo4oXCGwxUYsgX5akfbOk619APpX1wpZMw4WsHqy/5KQOgmcBp4zp
            -----END PRIVATE KEY-----
          '';
          cert = ''
            -----BEGIN CERTIFICATE-----
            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
            -----END CERTIFICATE-----
          '';
        };

        # 83 (Retired 2): hybrid MLKEM768-P256 with PIN=always (exercises strict VERIFY -> GA -> GET DATA(0x5FC121))
        "83" = {
          pin_policy = "always";
          touch_policy = "never";
          key = ''
            -----BEGIN PRIVATE KEY-----
            MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgso3fg8ubhdiGFi5R
            fZJ4m9DxIS5mO/yUEDgLdzrlvFOhRANCAAQnusXaUdoCPwGkeZGzYyUsoObo8RpM
            GTRYmF59+2I8CJRyXrecvqllMIGHgIVOSU/hVgumHFIJ9JN/k5EalzXS
            -----END PRIVATE KEY-----
          '';
          cert = ''
            -----BEGIN CERTIFICATE-----
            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
            -----END CERTIFICATE-----
          '';
        };
      };

      data = {
        # PIN-protected Cardholder Iris Images (0x5FC121): E1 22 C1 20 <32B AES-256-GCM sealing key>
        "5fc121" = "e122c120101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
        # C2SP piv-data objects with AES-256-GCM sealed RFC 9935 ML-KEM-768 seeds
        "5fa182" =
          "633273702e6f72672f7069762d646174615ad9b6ef399d67e78a1961ffafd58b92211a47f72d53bfc9c731d7bee847c97613633273702e6f72672f7069762d6879627269640100728282828282828282828282828c6f3f7283b9bf78274fd6057d5e04d7e17602e8e5b4a648ae40f0ec97f499a3dda864a0eb1e90f9de431916057170ad87e7809b55c6654db28badc0a6c8713638bd1f5728894193c13b4655c6a62a6dcf402c2579078e881791cf766cac82c1a3c92a1be834";
        "5fa183" =
          "633273702e6f72672f7069762d64617461ab1f05613d04f12189939c8dcf1b385790984a490a401072a689545b05701cd413633273702e6f72672f7069762d687962726964010072838383838383838383838383f4b9e3d17e685c1b64489ef09cf0a9ada5d14f4703a12eaaadde7b2e3c32e9e61002b8ad35dae2f6ac599b5b2a445c2dae97c04d9820463d406bcf4ef90d4372f35045b1d10043d2e7ac7f51c691fd14c0bac92fddeb8413a2795e017c5a2273cd7130805ccd";
      };
    };

    environment.systemPackages = [
      pkgs.age
    ];
  };

  testScript = ''
    wait_for_sshd()
    wait_for_agent_sockets(ssh=True, age=True)

    # 1. Verify age-plugin-smith-agent --list outputs age1tagpq1... recipients for 0x82 and 0x83 with no warnings
    list_output = run_user("age-plugin-smith-agent --list").strip()
    assert "# Serial: 87654321, Slot: 0x82" in list_output, f"Missing slot 0x82 metadata:\n{list_output}"
    assert "# Serial: 87654321, Slot: 0x83" in list_output, f"Missing slot 0x83 metadata:\n{list_output}"
    assert "# Warning:" not in list_output, f"Unexpected warning in --list:\n{list_output}"
    recipients = [
        line.strip()
        for line in list_output.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(recipients) == 2, f"Expected 2 hybrid recipients, got: {recipients!r}"
    for r in recipients:
        assert r.startswith("age1tagpq1"), f"Expected age1tagpq1... recipient, got: {r!r}"

    # 2. Export identities for slots 82 and 83
    for slot in ("82", "83"):
        id_out = run_user(f"age-plugin-smith-agent --identity --slot {slot}").strip()
        id_lines = [
            line.strip()
            for line in id_out.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        assert len(id_lines) == 1, f"Expected 1 identity for slot {slot}, got: {id_out!r}"
        assert id_lines[0].startswith("AGE-PLUGIN-SMITH-AGENT-1"), (
            f"Expected AGE-PLUGIN-SMITH-AGENT-1... for slot {slot}, got: {id_lines[0]!r}"
        )
        run_user(f"age-plugin-smith-agent --identity --slot {slot} > {tmp_dir}/id-{slot}.txt")

    # 3. Encrypt with age -e -i <identity> (emits mlkem768p256tagv2 with postquantum label) and decrypt
    plaintext = "hello hybrid mlkem768p256tagv2"
    run_user(f"printf '%s\n' '{plaintext}' > {tmp_dir}/plaintext.txt")

    for slot in ("82", "83"):
        cipher = f"{tmp_dir}/cipher-{slot}.age"
        run_user(f"age -e -i {tmp_dir}/id-{slot}.txt -o {cipher} {tmp_dir}/plaintext.txt")
        header = run_user(f"sed '/^--- /q' {cipher}")
        assert "mlkem768p256tagv2" in header, f"Missing mlkem768p256tagv2 stanza for slot {slot}:\n{header}"

        pinentry.set_responses("123456")
        decrypted = run_user(f"age -d -i {tmp_dir}/id-{slot}.txt {cipher}").strip()
        assert decrypted == plaintext, f"Slot {slot} decrypt mismatch: {decrypted!r}"

    # 4. Interleave SSH auth (9a) and hybrid age decryption (82 PIN=once, 83 PIN=always) without smithd restarting
    initial_pid = get_agent_pid()

    pinentry.set_responses("123456")
    assert ssh_auth("${pubKeyFile}") == "ok"

    pinentry.set_responses("123456")
    assert run_user(f"age -d -i {tmp_dir}/id-82.txt {tmp_dir}/cipher-82.age").strip() == plaintext

    pinentry.set_responses("123456")
    assert ssh_auth("${pubKeyFile}") == "ok"

    pinentry.set_responses("123456")
    assert run_user(f"age -d -i {tmp_dir}/id-83.txt {tmp_dir}/cipher-83.age").strip() == plaintext

    pinentry.set_responses("123456")
    assert ssh_auth("${pubKeyFile}") == "ok"

    assert get_agent_pid() == initial_pid, "smithd restarted unexpectedly during interleaved operations"
  '';
}
