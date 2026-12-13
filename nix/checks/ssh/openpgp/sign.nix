{ pkgs, ... }:
let
  authPubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK1A88n4jUSTSIjnpgeRY7OsmY6+Xk4oSrR8SbHjeSnv";
  signPubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJlv2RY10VzoVaFtZIByr3T49+n/ZZokJKFxUA5HmP/u";
  authPubFile = pkgs.writeText "openpgp-auth.pub" "${authPubKey}\n";
  signPubFile = pkgs.writeText "openpgp-sign.pub" "${signPubKey}\n";
  authAllowedSigners = pkgs.writeText "allowed_signers_auth" "auth@example ${authPubKey}\n";
  signAllowedSigners = pkgs.writeText "allowed_signers_sign" "sign@example ${signPubKey}\n";
in
{
  nodes.host = {
    home-manager.users.testuser.services.smith-agent.enable = true;

    services.sftcrd.config = {
      pgp.slots = {
        auth.key = ''
          -----BEGIN PRIVATE KEY-----
          MC4CAQAwBQYDK2VwBCIEIJbJT0jnAugSn9DHay97cqgLdCbGsK0F0sHgA99Ndtks
          -----END PRIVATE KEY-----
        '';
        sign.key = ''
          -----BEGIN PRIVATE KEY-----
          MC4CAQAwBQYDK2VwBCIEIC+Lw9E0+qXwbDS3u0R+ta//c+ekDb6CgXN/js2Kv8XM
          -----END PRIVATE KEY-----
        '';
      };
    };
  };

  testScript = ''
    wait_for_agent_sockets(ssh=True)

    # Verify ssh-add -L lists the pre-configured Auth and Sign identities
    agent_output = run_user("ssh-add -L").strip()
    expected_output = "\n".join([
        "${authPubKey} 05397FB1:openpgp:AUT",
        "${signPubKey} 05397FB1:openpgp:SIG",
    ])
    assert agent_output == expected_output, f"Expected:\n{expected_output!r}\nGot:\n{agent_output!r}"

    run_user(f"printf 'hello openpgp signing\n' > {tmp_dir}/payload")

    slots = [
        ("auth@example", "${authPubFile}", "${authAllowedSigners}"),
        ("sign@example", "${signPubFile}", "${signAllowedSigners}"),
    ]

    for principal, pub_file, allowed_signers in slots:
        # Test cancelled pinentry
        pinentry.cancel()
        run_user_fail(f"ssh-keygen -Y sign -f {pub_file} -n file {tmp_dir}/payload")

        # Provide valid OpenPGP user PIN, sign, and verify
        pinentry.set_responses("123456")
        run_user(f"ssh-keygen -Y sign -f {pub_file} -n file {tmp_dir}/payload")
        host.succeed(f"ssh-keygen -Y verify -f {allowed_signers} -I {principal} -n file -s {tmp_dir}/payload.sig < {tmp_dir}/payload")
        run_user(f"rm -f {tmp_dir}/payload.sig")

    # Verify mockPinentry was invoked with the expected card description and GETPIN count
    pinentry_log = pinentry.read_log()
    assert "SETDESC Please unlock OpenPGP card 05397FB1" in pinentry_log, f"Missing SETDESC in pinentry log:\n{pinentry_log}"
    assert pinentry_log.count("GETPIN") == 4, f"Expected 4 GETPIN calls, got:\n{pinentry_log}"
  '';
}
