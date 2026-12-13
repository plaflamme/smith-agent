{ pkgs, ... }:
let
  ecdsaPubKey = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO23Pn1SC+Iz1QgYPfnqK8NMFcFRCJejr5d+EQpf6d361VcKPuIVCbUSjm5bBxR50zbCMSoXkhtquVPA3VWjuCw=";
  ecdsaPubKeyFile = pkgs.writeText "piv.pub" "${ecdsaPubKey}\n";
  ecdsaAllowedSignersFile = pkgs.writeText "allowed_signers_ecdsa" "test@example ${ecdsaPubKey}\n";

  rsaPubKey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDbipM87LW45e+jYxDzVdwpVB3e9mjRfCWA4eNJ/+FLbjq/IC+DYm+BIxFC/7dbdUjRjQyr/J5TxqXxuBsR5OsESj90I/Gy55QWtUT/DIfHNBhMWxlurs8M5MidGMF55aOv+FAOjUjrJMMBjOlxj/uZY3U0gWTgzhlG8SX6d++aMVrSsUG4OJUSNYC9qc9YtwxHNzbwEFIxqmrT7JfzDdbdzyhOWuoxFGSD07qfD/U5/x/uE3u6RTT3E4py9vrHnh3d66wop0qPB9245vGVceKATwQlnmFZ/XMLy4FNmEL+D+iLIsOnlXs6zrJ+wY6hn/ZLPs9/U4Al0oTYYbfmtTAN";
  rsaPubKeyFile = pkgs.writeText "piv-rsa.pub" "${rsaPubKey}\n";
  rsaAllowedSignersFile = pkgs.writeText "allowed_signers_rsa" "test@example ${rsaPubKey}\n";
in
{
  nodes.host = {
    home-manager.users.testuser.services.smith-agent.enable = true;

    services.sftcrd.config = {
      piv.slots."9a" = {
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
      piv.slots."82" = {
        key = ''
          -----BEGIN PRIVATE KEY-----
          MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDbipM87LW45e+j
          YxDzVdwpVB3e9mjRfCWA4eNJ/+FLbjq/IC+DYm+BIxFC/7dbdUjRjQyr/J5TxqXx
          uBsR5OsESj90I/Gy55QWtUT/DIfHNBhMWxlurs8M5MidGMF55aOv+FAOjUjrJMMB
          jOlxj/uZY3U0gWTgzhlG8SX6d++aMVrSsUG4OJUSNYC9qc9YtwxHNzbwEFIxqmrT
          7JfzDdbdzyhOWuoxFGSD07qfD/U5/x/uE3u6RTT3E4py9vrHnh3d66wop0qPB924
          5vGVceKATwQlnmFZ/XMLy4FNmEL+D+iLIsOnlXs6zrJ+wY6hn/ZLPs9/U4Al0oTY
          YbfmtTANAgMBAAECggEATpyZSmiMTY/wNjYj/K4S7q2TIKJlOBXXLAY2p+m7F5J5
          8LQqr0YRHVGcPbxpQJOHppl2HyOO4fqwsxQ0hTzONrQLcp/oTSKFMXhpI1auS9NI
          nBbGzY5Ez54gg7g4l1h2O22T5RIMOT7poOV/Nc3TzsIBVvK6V5EVFgUFj2Fg53n4
          82tZsfCREtQyqtTymk0ziiSgWEqT09sxJpxT73mwGb3V8qx+1zHpCwFJPBVBmCLR
          7HjZlw+dz6r6zJbeHoJRsGLui/AU+xfzJ9Viu6nWpjClfgaqxfr05XiqDfAKvOBi
          XtLgoQQV5Y7/wRGRn4p1zIVPMPPhnUIxQHB1hoOW1QKBgQDympzwxHWBFDKcFuAg
          PZo47PI03eO71HPUBGkrzgwylLpL5gxBDvwQ4tk4nHhBtEQwuihs2j6n0hFq72rC
          0bWP7gkogHsMlpO/1QhKdyM6diHgQE/y2yJRLynSx7ZU/Db4jKj2v3UhD/aWqM8k
          Zkusz8iE6Nr2ghLMtQCGXIJQewKBgQDnqfRXQ+sD/AiomPWhoXKHJmKFuI7gJb23
          z/HLCFpNpFt0wY8xPIe0TgMzHNhUTg6xSpmwC3DfCOuJWJ0hcL/JHD6kFzJ2B5XE
          orRrCtbn1bvdg8zx2peYrWPHWFvGcP9KZOWm8d8FAVNuS679fYNKOWsO7IfY/V4w
          FgIqiV5PFwKBgQDq2jgBb/3cZgQUTKTNMTVh1CcofIEgbKtwXJC/Yik2sfmizeGg
          /XOQmTn1bquP14WHsj6+GYw8A8TuwzSTwlVELwfYmIAGEKKZOw5an/iPeJqUr011
          6SLQepq/PKxKmxpQBELxEyi9R+nLsUFNmGW7ti4EVDLcHdE7MCGA8H8KjwKBgATL
          +xg3es1JUbCUAjoHisSLoeyc5rBzd5svvhTzJlOHPLGNNHbThwfPubc8OKp+N0Wq
          gsYnZn3nxGDCqfZATGhQomdpZ40UGSDKMawpvEtunIY4rWywlwT9ShydksDoJBEZ
          R7wONAz5ew3EmWn8SFSoHbRgZ2uxy1p5ii/xSjefAoGAU87kb3ubylrkhbxrarad
          FW1iPacpDKbLNfsjgXkV3GhzzRaWMmrR/3fH690YPRE6q7gZl1bRluHIpB9xR6eS
          JGFy/kn5Eemmp0diVTkRRsaFU3gZ0wdZ5ABG9uPZPm8Q6EFX0Tf/BCS4tBNQF34J
          BMVVMSbmw/GbSNQFvfCIQbM=
          -----END PRIVATE KEY-----
        '';
        cert = ''
          -----BEGIN CERTIFICATE-----
          MIIDDzCCAfegAwIBAgIUarpc5UA0S+CKjnxEeLMF0F2RkM4wDQYJKoZIhvcNAQEL
          BQAwFzEVMBMGA1UEAwwMdGVzdC1waXYtcnNhMB4XDTI2MTIxMTE5NTU1NFoXDTM2
          MTIwODE5NTU1NFowFzEVMBMGA1UEAwwMdGVzdC1waXYtcnNhMIIBIjANBgkqhkiG
          9w0BAQEFAAOCAQ8AMIIBCgKCAQEA24qTPOy1uOXvo2MQ81XcKVQd3vZo0XwlgOHj
          Sf/hS246vyAvg2JvgSMRQv+3W3VI0Y0Mq/yeU8al8bgbEeTrBEo/dCPxsueUFrVE
          /wyHxzQYTFsZbq7PDOTInRjBeeWjr/hQDo1I6yTDAYzpcY/7mWN1NIFk4M4ZRvEl
          +nfvmjFa0rFBuDiVEjWAvanPWLcMRzc28BBSMapq0+yX8w3W3c8oTlrqMRRkg9O6
          nw/1Of8f7hN7ukU09xOKcvb6x54d3eusKKdKjwfduObxlXHigE8EJZ5hWf1zC8uB
          TZhC/g/oiyLDp5V7Os6yfsGOoZ/2Sz7Pf1OAJdKE2GG35rUwDQIDAQABo1MwUTAd
          BgNVHQ4EFgQUyXNzCEIlepFw0QlGxpVqAw/GCOswHwYDVR0jBBgwFoAUyXNzCEIl
          epFw0QlGxpVqAw/GCOswDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOC
          AQEAHS3K2Oai5LOlXOotJ2Sf3J6jqggWZh1O1YRDJVcTYYvpLgL4CjQhz7zcofxn
          IXSmRCPoF3oRxADhMzm8hGF0rfAas546NpWoYpg6g331BqWW0mDLOWgfdogfiXcC
          4jGm5Hv+C9wBELK3nOzj60X2IBQrU3Eu3jkDW4fL1DohvUqGypynPON42/OiTl8e
          Mg2SvPA0gZNnKueHmgZS+enKGfisnfxw4m26SNvRRALVcjVTCsqMIO4RUOD3Px0t
          d5T24sSMNcWczD0BQljEs5kxsXjRKtKyY3epDp1V8Jmae3jEd3sdJ7H9bvJO5DrX
          qftoc7+73cHixwSp+G1wYguqxA==
          -----END CERTIFICATE-----
        '';
      };
    };
  };

  testScript = ''
    wait_for_agent_sockets(ssh=True)

    # Verify ssh-add -L lists both pre-configured PIV identities
    agent_output = run_user("ssh-add -L").strip().splitlines()
    expected_lines = [
        "${ecdsaPubKey} 87654321:piv:9A",
        "${rsaPubKey} 87654321:piv:82",
    ]
    assert agent_output == expected_lines, f"Expected:\n{expected_lines!r}\nGot:\n{agent_output!r}"

    run_user(f"printf 'hello piv signing\n' > {tmp_dir}/payload")

    # First test cancelled pinentry: signing must fail without crashing the agent
    pinentry.cancel()
    run_user_fail(f"ssh-keygen -Y sign -f ${ecdsaPubKeyFile} -n file {tmp_dir}/payload")

    # Now provide the valid PIV PIN via mockPinentry and sign with ECDSA (9A)
    pinentry.set_responses("123456")
    run_user(f"ssh-keygen -Y sign -f ${ecdsaPubKeyFile} -n file {tmp_dir}/payload")

    # Verify the ECDSA signature against the static allowed_signers file
    host.succeed(f"ssh-keygen -Y verify -f ${ecdsaAllowedSignersFile} -I test@example -n file -s {tmp_dir}/payload.sig < {tmp_dir}/payload")
    run_user(f"rm {tmp_dir}/payload.sig")

    # RSA-2048 signing (82): rsa-sha2-256 and rsa-sha2-512
    for hashalg in ("sha256", "sha512"):
        run_user(f"ssh-keygen -Y sign -f ${rsaPubKeyFile} -n file -O hashalg={hashalg} {tmp_dir}/payload")
        verify_out = host.succeed(
            f"ssh-keygen -Y verify -v -f ${rsaAllowedSignersFile} -I test@example -n file -s {tmp_dir}/payload.sig < {tmp_dir}/payload 2>&1"
        )
        assert f'signature made with hash "{hashalg}"' in verify_out, f"Expected {hashalg} in verify output:\n{verify_out}"
        run_user(f"rm {tmp_dir}/payload.sig")

    # Verify mockPinentry was invoked with the expected card description and GETPIN
    pinentry_log = pinentry.read_log()
    assert "SETDESC Please unlock PIV card 87654321" in pinentry_log, f"Missing SETDESC in pinentry log:\n{pinentry_log}"
    assert pinentry_log.count("GETPIN") == 2, f"Expected 2 GETPIN calls, got:\n{pinentry_log}"
  '';
}
