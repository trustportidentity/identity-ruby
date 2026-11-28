# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/trustportidentity/identity"

class IdentityTest < Minitest::Test
  def test_pkce_and_oauth_flow
    pkce = TrustPortIdentity::Identity.generate_pkce
    assert pkce[:code_verifier].length >= 43
    assert pkce[:code_challenge].length >= 43
    assert_equal "S256", pkce[:method]

    state = TrustPortIdentity::Identity.generate_state
    nonce = TrustPortIdentity::Identity.generate_nonce

    client = TrustPortIdentity::Identity::Client.new(
      issuer: "https://id.trustportidentity.com/",
      client_id: "client_123",
      redirect_uri: "https://app.example.com/callback"
    )

    url = client.build_authorization_url(state: state, nonce: nonce, code_challenge: pkce[:code_challenge])
    assert url.start_with?("https://id.trustportidentity.com/oauth/authorize?")
    assert_includes url, "code_challenge_method=S256"

    code = client.verify_callback({ code: "auth_code_1", state: state, iss: "https://id.trustportidentity.com" }, expected_state: state)
    assert_equal "auth_code_1", code

    assert_raises(ArgumentError) do
      client.verify_callback({ code: "x", state: "wrong" }, expected_state: state)
    end
  end
end
