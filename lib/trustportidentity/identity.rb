# frozen_string_literal: true

require "base64"
require "digest"
require "json"
require "net/http"
require "securerandom"
require "uri"

module TrustPortIdentity
  class OAuthError < StandardError
    attr_reader :code, :description, :status_code

    def initialize(code, description = "", status_code = 400)
      @code = code
      @description = description
      @status_code = status_code
      msg = description.empty? ? "TrustPort OAuth error: #{code}" : "TrustPort OAuth error (#{code}): #{description}"
      super(msg)
    end
  end

  module Identity
    module_function

    def generate_pkce
      verifier = Base64.urlsafe_encode64(SecureRandom.random_bytes(48), padding: false)
      challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(verifier), padding: false)
      { code_verifier: verifier, code_challenge: challenge, method: "S256" }
    end

    def generate_state
      Base64.urlsafe_encode64(SecureRandom.random_bytes(32), padding: false)
    end

    def generate_nonce
      Base64.urlsafe_encode64(SecureRandom.random_bytes(32), padding: false)
    end

    class Client
      attr_reader :issuer

      def initialize(issuer:, client_id:, client_secret: "", redirect_uri: "", scopes: %w[openid profile email], timeout: 15)
        @issuer = issuer.to_s.strip.sub(%r{/+$}, "")
        raise ArgumentError, "issuer is required" if @issuer.empty?

        @client_id = client_id.to_s
        @client_secret = client_secret.to_s
        @redirect_uri = redirect_uri.to_s
        @scopes = scopes && !scopes.empty? ? scopes : %w[openid profile email]
        @timeout = timeout
      end

      def build_authorization_url(state: nil, nonce: nil, code_challenge: nil, redirect_uri: nil, scopes: nil, prompt: nil)
        raise ArgumentError, "client_id is required" if @client_id.empty?

        target_redirect = redirect_uri && !redirect_uri.empty? ? redirect_uri : @redirect_uri
        raise ArgumentError, "redirect_uri is required" if target_redirect.empty?

        params = {
          "response_type" => "code",
          "client_id" => @client_id,
          "redirect_uri" => target_redirect,
          "scope" => (scopes || @scopes).join(" ")
        }
        params["state"] = state if state && !state.empty?
        params["nonce"] = nonce if nonce && !nonce.empty?
        if code_challenge && !code_challenge.empty?
          params["code_challenge"] = code_challenge
          params["code_challenge_method"] = "S256"
        end
        params["prompt"] = prompt if prompt && !prompt.empty?

        "#{@issuer}/oauth/authorize?#{URI.encode_www_form(params)}"
      end

      def verify_callback(params, expected_state: nil)
        p = params.transform_keys(&:to_s)
        if p["error"] && !p["error"].empty?
          raise OAuthError.new(p["error"], p["error_description"].to_s)
        end
        if expected_state && !expected_state.empty?
          actual = p["state"].to_s
          raise ArgumentError, "OAuth state mismatch" unless secure_compare(expected_state, actual)
        end
        iss = p["iss"].to_s.sub(%r{/+$}, "")
        raise ArgumentError, "OAuth issuer mismatch" if !iss.empty? && iss != @issuer

        code = p["code"].to_s
        raise ArgumentError, "Missing authorization code in callback" if code.empty?

        code
      end

      def exchange_code(code:, code_verifier: nil, redirect_uri: nil)
        form = {
          "grant_type" => "authorization_code",
          "code" => code
        }
        target_redirect = redirect_uri && !redirect_uri.empty? ? redirect_uri : @redirect_uri
        form["redirect_uri"] = target_redirect unless target_redirect.empty?
        form["code_verifier"] = code_verifier if code_verifier && !code_verifier.empty?

        uri = URI("#{@issuer}/oauth/token")
        req = Net::HTTP::Post.new(uri)
        req["Accept"] = "application/json"
        if !@client_id.empty? && !@client_secret.empty?
          req.basic_auth(@client_id, @client_secret)
        elsif !@client_id.empty?
          form["client_id"] = @client_id
        end
        req.set_form_data(form)

        execute_json(uri, req, "token_exchange_failed")
      end

      def get_userinfo(access_token)
        uri = URI("#{@issuer}/oidc/userinfo")
        req = Net::HTTP::Get.new(uri)
        req["Authorization"] = "Bearer #{access_token}"
        req["Accept"] = "application/json"
        execute_json(uri, req, "userinfo_failed")
      end

      def build_logout_url(post_logout_redirect_uri: nil, state: nil)
        params = {}
        params["post_logout_redirect_uri"] = post_logout_redirect_uri if post_logout_redirect_uri && !post_logout_redirect_uri.empty?
        params["state"] = state if state && !state.empty?
        qs = URI.encode_www_form(params)
        qs.empty? ? "#{@issuer}/oidc/logout" : "#{@issuer}/oidc/logout?#{qs}"
      end

      private

      def execute_json(uri, req, err_code)
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == "https"
        http.read_timeout = @timeout
        http.open_timeout = @timeout
        resp = http.request(req)
        code = resp.code.to_i
        raise OAuthError.new(err_code, resp.body.to_s, code) if code < 200 || code >= 300

        JSON.parse(resp.body)
      end

      def secure_compare(a, b)
        return false unless a.bytesize == b.bytesize

        l = a.unpack("C*")
        res = 0
        b.each_byte { |byte| res |= byte ^ l.shift }
        res.zero?
      end
    end
  end
end
