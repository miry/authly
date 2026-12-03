require "../spec_helper"

module RefreshSpec
  def self.refresh(token : String, client = "1", secret = "secret", scope : String? = nil) : Authly::AccessToken
    if scope
      Authly.access_token("refresh_token", client_id: client, client_secret: secret, refresh_token: token, scope: scope)
    else
      Authly.access_token("refresh_token", client_id: client, client_secret: secret, refresh_token: token)
    end
  end

  def self.rejected(code : Symbol = :invalid_grant, &)
    expect_raises(Authly::Error, Authly::ERROR_MSG[code]) { yield }
  end

  # Records the TTL a family revocation is stored with
  class TtlStore < Authly::InMemoryStore
    getter ttls = {} of String => Time::Span

    def revoke(token_id : String, ttl : Time::Span)
      @ttls[token_id] = ttl
      revoke(token_id)
    end
  end

  def self.claims(token : String) : Hash(String, JSON::Any)
    Authly.jwt_decode(token).first.as_h
  end

  def self.forged(claims : Hash(String, String | Int64)) : String
    Authly.jwt_encode({"iss" => Authly.config.issuer, "exp" => 1.hour.from_now.to_unix, "jti" => Random::Secure.hex(8)}.merge(claims))
  end

  def self.opaque_token : String
    Random::Secure.hex(32)
  end

  # A refresh token the opaque grant reads from the store, carrying every claim it validates.
  # `fexp` ends the rotation family; `exp` is the lifetime of this token and never outlives `fexp`.
  def self.store_opaque_refresh(token : String, cid : String = "1", sub : String = "john",
                                scope : String = "read write", iat : Int64 = Time.utc.to_unix,
                                exp : Int64 = 1.hour.from_now.to_unix, fexp : Int64 = 1.day.from_now.to_unix,
                                fid : String = "family-#{Random::Secure.hex(4)}",
                                jti : String = Random::Secure.hex(16)) : String
    payload = {} of String => (String | Int64 | Bool | Float64)
    payload["cid"] = cid
    payload["sub"] = sub
    payload["iat"] = iat
    payload["exp"] = exp
    payload["token_type"] = "refresh_token"
    payload["jti"] = jti
    payload["scope"] = scope
    payload["fid"] = fid
    payload["fexp"] = fexp
    Authly.config.token_store.store(token, payload)
    token
  end

  def self.opaque_payload(token : String)
    Authly.config.token_store.fetch(token)
  end

  def self.post(path : String, form : Hash(String, String), basic : String? = nil) : Int32
    headers = HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded"}
    headers["Authorization"] = "Basic #{Base64.strict_encode(basic)}" if basic
    io = IO::Memory.new
    response = HTTP::Server::Response.new(io)
    context = HTTP::Server::Context.new(HTTP::Request.new("POST", path, headers, HTTP::Params.encode(form)), response)
    OAUTH_HANDLER.call(context)
    response.close
    response.status_code
  end

  # A store whose fetched payloads are `JSON::Any`, as a store that serializes to JSON hands back.
  class JsonAnyStore < Authly::InMemoryStore
    def fetch(token_id : String) : Hash(String, JSON::Any)
      JSON.parse(super.to_json).as_h
    end
  end

  # A store that reports an unknown token with `KeyError`, which the `TokenStore` contract allows.
  class KeyErrorStore < Authly::InMemoryStore
    def fetch(token_id : String)
      super
    rescue Authly::Error
      raise KeyError.new("unknown token")
    end
  end
end

describe "Refresh token hardening" do
  describe "what is accepted as a refresh token" do
    it "refuses an access token" do
      issued = Authly::AccessToken.new("1", "read")
      RefreshSpec.rejected { RefreshSpec.refresh(issued.access_token) }
    end

    it "refuses an authorization code" do
      code = Authly::Code.new("1", "read", "https://www.example.com/callback", "", "", "john").jwt
      RefreshSpec.rejected { RefreshSpec.refresh(code) }
    end

    it "refuses a token that names no type" do
      RefreshSpec.rejected { RefreshSpec.refresh(RefreshSpec.forged({"sub" => "1", "cid" => "1"})) }
    end

    it "refuses an expired refresh token" do
      token = RefreshSpec.forged({"token_type" => "refresh_token", "sub" => "1", "cid" => "1", "scope" => "read", "fid" => "f", "exp" => 1.minute.ago.to_unix})
      RefreshSpec.rejected { RefreshSpec.refresh(token) }
    end

    it "refuses a revoked refresh token" do
      issued = Authly::AccessToken.new("1", "read")
      Authly.revoke(issued.refresh_token.not_nil!)
      RefreshSpec.rejected { RefreshSpec.refresh(issued.refresh_token.not_nil!) }
    end
  end

  describe "client binding" do
    it "refuses a refresh token issued to another client" do
      issued = Authly::AccessToken.new("1", "read")
      RefreshSpec.rejected { RefreshSpec.refresh(issued.refresh_token.not_nil!, client: "test_client", secret: "test_secret") }
    end

    it "does not consume the token when another client tried it" do
      issued = Authly::AccessToken.new("1", "read")
      RefreshSpec.rejected { RefreshSpec.refresh(issued.refresh_token.not_nil!, client: "test_client", secret: "test_secret") }
      RefreshSpec.refresh(issued.refresh_token.not_nil!).access_token.should_not be_empty
    end
  end

  describe "rotation" do
    it "answers with a new refresh token and takes the old one out of use" do
      first = Authly::AccessToken.new("1", "read write", subject: "john")
      second = RefreshSpec.refresh(first.refresh_token.not_nil!)

      second.refresh_token.not_nil!.should_not eq first.refresh_token.not_nil!
      RefreshSpec.rejected { RefreshSpec.refresh(first.refresh_token.not_nil!) }
    end

    it "lets the new refresh token be used in turn" do
      first = Authly::AccessToken.new("1", "read", subject: "john")
      third = RefreshSpec.refresh(RefreshSpec.refresh(first.refresh_token.not_nil!).refresh_token.not_nil!)
      third.access_token.should_not be_empty
    end

    it "redeems a refresh token once even when the store is asked twice" do
      issued = Authly::AccessToken.new("1", "read")
      jti = Authly.jwt_decode(issued.refresh_token.not_nil!).first["jti"].as_s
      results = Array.new(4) { Authly.config.token_store.consume(jti) }
      results.count(true).should eq 1
    end

    it "revokes the whole family when a consumed refresh token is presented again" do
      first = Authly::AccessToken.new("1", "read", subject: "john")
      second = RefreshSpec.refresh(first.refresh_token.not_nil!)

      RefreshSpec.rejected { RefreshSpec.refresh(first.refresh_token.not_nil!) }
      RefreshSpec.rejected { RefreshSpec.refresh(second.refresh_token.not_nil!) }
    end

    it "keeps the subject of the original grant" do
      first = Authly::AccessToken.new("1", "read", subject: "john")
      RefreshSpec.refresh(first.refresh_token.not_nil!).sub.should eq "john"
    end

    it "keeps other families alone" do
      mine = Authly::AccessToken.new("1", "read", subject: "john")
      other = Authly::AccessToken.new("1", "read", subject: "john")
      RefreshSpec.refresh(mine.refresh_token.not_nil!)
      RefreshSpec.rejected { RefreshSpec.refresh(mine.refresh_token.not_nil!) }
      RefreshSpec.refresh(other.refresh_token.not_nil!).access_token.should_not be_empty
    end
  end

  describe "scope" do
    it "carries the original scope into the refreshed token" do
      first = Authly::AccessToken.new("1", "read write", subject: "john")
      RefreshSpec.refresh(first.refresh_token.not_nil!).scope.should eq "read write"
    end

    it "keeps the original scope through every rotation" do
      first = Authly::AccessToken.new("1", "read write", subject: "john")
      second = RefreshSpec.refresh(first.refresh_token.not_nil!, scope: "read")
      second.scope.should eq "read"
      RefreshSpec.refresh(second.refresh_token.not_nil!).scope.should eq "read write"
    end

    it "narrows the scope on request" do
      first = Authly::AccessToken.new("1", "read write", subject: "john")
      RefreshSpec.refresh(first.refresh_token.not_nil!, scope: "write").scope.should eq "write"
    end

    it "refuses a scope the original grant did not have" do
      first = Authly::AccessToken.new("1", "read", subject: "john")
      RefreshSpec.rejected(:invalid_scope) { RefreshSpec.refresh(first.refresh_token.not_nil!, scope: "read admin") }
    end

    it "does not consume the token when the scope is refused" do
      first = Authly::AccessToken.new("1", "read", subject: "john")
      RefreshSpec.rejected(:invalid_scope) { RefreshSpec.refresh(first.refresh_token.not_nil!, scope: "admin") }
      RefreshSpec.refresh(first.refresh_token.not_nil!).scope.should eq "read"
    end
  end

  describe "absolute lifetime" do
    it "stamps a new family with its end and never lets a token outlive it" do
      first = Authly::AccessToken.new("1", "read", subject: "john")
      claims = RefreshSpec.claims(first.refresh_token.not_nil!)
      claims["fexp"].as_i64.should be_close((Time.utc + Authly.config.refresh_absolute_ttl).to_unix, 5)
      claims["exp"].as_i64.should be <= claims["fexp"].as_i64
    end

    it "carries the end of the family through every rotation" do
      first = Authly::AccessToken.new("1", "read", subject: "john")
      second = RefreshSpec.refresh(first.refresh_token.not_nil!)
      RefreshSpec.claims(second.refresh_token.not_nil!)["fexp"].should eq RefreshSpec.claims(first.refresh_token.not_nil!)["fexp"]
    end

    it "keeps the end of the family when the setting changes in between" do
      previous = Authly.config.refresh_absolute_ttl
      Authly.config.refresh_absolute_ttl = 10.days
      first = Authly::AccessToken.new("1", "read", subject: "john")
      Authly.config.refresh_absolute_ttl = 20.days
      begin
        second = RefreshSpec.refresh(first.refresh_token.not_nil!)
        third = RefreshSpec.refresh(second.refresh_token.not_nil!)
        fexp = RefreshSpec.claims(first.refresh_token.not_nil!)["fexp"]
        RefreshSpec.claims(second.refresh_token.not_nil!)["fexp"].should eq fexp
        RefreshSpec.claims(third.refresh_token.not_nil!)["fexp"].should eq fexp
      ensure
        Authly.config.refresh_absolute_ttl = previous
      end
    end

    it "caps the lifetime of a token at the end of its family" do
      previous = Authly.config.refresh_absolute_ttl
      Authly.config.refresh_absolute_ttl = 30.minutes
      begin
        claims = RefreshSpec.claims(Authly::AccessToken.new("1", "read", subject: "john").refresh_token.not_nil!)
        claims["exp"].as_i64.should eq claims["fexp"].as_i64
      ensure
        Authly.config.refresh_absolute_ttl = previous
      end
    end

    it "refuses a token whose family has ended, however fresh the token is" do
      token = RefreshSpec.forged({"token_type" => "refresh_token", "sub" => "john", "cid" => "1", "scope" => "read", "fid" => "ended",
                                  "iat" => Time.utc.to_unix, "fexp" => 1.minute.ago.to_unix})
      RefreshSpec.rejected { RefreshSpec.refresh(token) }
    end

    it "counts a token without fexp from its own issue time" do
      stale = RefreshSpec.forged({"token_type" => "refresh_token", "sub" => "john", "cid" => "1", "scope" => "read", "fid" => "old",
                                  "iat" => (Time.utc - Authly.config.refresh_absolute_ttl - 1.day).to_unix})
      RefreshSpec.rejected { RefreshSpec.refresh(stale) }

      recent = RefreshSpec.forged({"token_type" => "refresh_token", "sub" => "john", "cid" => "1", "scope" => "read", "fid" => "recent",
                                   "iat" => Time.utc.to_unix})
      RefreshSpec.claims(RefreshSpec.refresh(recent).refresh_token.not_nil!)["fexp"]?.should_not be_nil
    end
  end

  describe "revoking a refresh token" do
    it "revokes its whole family" do
      first = Authly::AccessToken.new("1", "read", subject: "john")
      second = RefreshSpec.refresh(first.refresh_token.not_nil!)

      Authly.revoke(first.refresh_token.not_nil!)
      RefreshSpec.rejected { RefreshSpec.refresh(second.refresh_token.not_nil!) }
    end

    it "keeps other families alone" do
      mine = Authly::AccessToken.new("1", "read", subject: "john")
      other = Authly::AccessToken.new("1", "read", subject: "john")
      Authly.revoke(mine.refresh_token.not_nil!)
      RefreshSpec.refresh(other.refresh_token.not_nil!).access_token.should_not be_empty
    end

    it "does not touch a family when an access token is revoked" do
      issued = Authly::AccessToken.new("1", "read", subject: "john")
      Authly.revoke(issued.access_token)
      RefreshSpec.refresh(issued.refresh_token.not_nil!).access_token.should_not be_empty
    end

    it "stores the family revocation for refresh_ttl in a store that takes a TTL" do
      previous = Authly.config.token_store
      store = RefreshSpec::TtlStore.new
      Authly.config.token_store = store
      begin
        issued = Authly::AccessToken.new("1", "read", subject: "john")
        family = RefreshSpec.claims(issued.refresh_token.not_nil!)["fid"].as_s
        Authly.revoke(issued.refresh_token.not_nil!)
        store.ttls["refresh-family:#{family}"].should eq Authly.config.refresh_ttl
      ensure
        Authly.config.token_store = previous
      end
    end

    it "gives the family revocation of a replayed token the same TTL" do
      previous = Authly.config.token_store
      store = RefreshSpec::TtlStore.new
      Authly.config.token_store = store
      begin
        first = Authly::AccessToken.new("1", "read", subject: "john")
        RefreshSpec.refresh(first.refresh_token.not_nil!)
        RefreshSpec.rejected { RefreshSpec.refresh(first.refresh_token.not_nil!) }
        store.ttls.values.should eq [Authly.config.refresh_ttl]
      ensure
        Authly.config.token_store = previous
      end
    end
  end

  describe "the scopes the client may have now" do
    it "refuses a refresh whose scope the client no longer holds, without consuming the token" do
      Authly.clients << Authly::Client.new("shrunk", "secret", "https://www.example.com/callback", "shrunk", "read", "authorization_code refresh_token")
      token = RefreshSpec.forged({"token_type" => "refresh_token", "sub" => "john", "cid" => "shrunk", "scope" => "read write", "fid" => "shrunk-family",
                                  "iat" => Time.utc.to_unix, "fexp" => 1.day.from_now.to_unix, "jti" => "shrunk-jti"})

      RefreshSpec.rejected(:invalid_scope) { RefreshSpec.refresh(token, client: "shrunk") }
      Authly.config.token_store.revoked?("shrunk-jti").should be_false
      RefreshSpec.refresh(token, client: "shrunk", scope: "read").scope.should eq "read"
    end
  end

  describe "with the opaque strategy" do
    before_each do
      Authly.config.token_strategy = :opaque
      Authly.config.token_store = Authly::InMemoryStore.new
    end

    it "redeems an opaque refresh token once and rotates it" do
      first = Authly::AccessToken.new("1", "read write", subject: "john")
      second = RefreshSpec.refresh(first.refresh_token.not_nil!)

      second.access_token.should match(/^[a-f0-9]{64}$/)
      second.refresh_token.not_nil!.should match(/^[a-f0-9]{64}$/)
      second.refresh_token.not_nil!.should_not eq first.refresh_token.not_nil!
      second.sub.should eq "john"

      RefreshSpec.rejected { RefreshSpec.refresh(first.refresh_token.not_nil!) }
    end

    it "rotates an opaque token again and revokes the family when one is replayed" do
      first = Authly::AccessToken.new("1", "read write", subject: "john")
      second = RefreshSpec.refresh(first.refresh_token.not_nil!)
      third = RefreshSpec.refresh(second.refresh_token.not_nil!)

      third.sub.should eq "john"

      RefreshSpec.rejected { RefreshSpec.refresh(first.refresh_token.not_nil!) }
      RefreshSpec.rejected { RefreshSpec.refresh(third.refresh_token.not_nil!) }
    end

    it "refuses an opaque token whose family has ended" do
      token = RefreshSpec.store_opaque_refresh(
        RefreshSpec.opaque_token,
        exp: 1.hour.from_now.to_unix, fexp: 1.minute.ago.to_unix)

      RefreshSpec.rejected { RefreshSpec.refresh(token) }
    end

    it "refuses an opaque token whose own expiry has passed" do
      token = RefreshSpec.store_opaque_refresh(
        RefreshSpec.opaque_token,
        exp: 1.minute.ago.to_unix, fexp: 1.day.from_now.to_unix)

      RefreshSpec.rejected { RefreshSpec.refresh(token) }
    end

    it "carries fexp through opaque rotation" do
      first = Authly::AccessToken.new("1", "read write", subject: "john")
      fexp = RefreshSpec.opaque_payload(first.refresh_token.not_nil!)["fexp"]

      second = RefreshSpec.refresh(first.refresh_token.not_nil!)

      RefreshSpec.opaque_payload(second.refresh_token.not_nil!)["fexp"].should eq fexp
    end

    it "caps the stored expiry of an opaque token at the end of its family" do
      previous = Authly.config.refresh_absolute_ttl
      Authly.config.refresh_absolute_ttl = 10.minutes
      begin
        issued = Authly::AccessToken.new("1", "read write", subject: "john")

        stored = RefreshSpec.opaque_payload(issued.refresh_token.not_nil!)
        stored["exp"].as(Int64).should eq stored["fexp"].as(Int64)
      ensure
        Authly.config.refresh_absolute_ttl = previous
      end
    end

    it "narrows the scope of an opaque token on request" do
      first = Authly::AccessToken.new("1", "read write", subject: "john")

      RefreshSpec.refresh(first.refresh_token.not_nil!, scope: "read").scope.should eq "read"
    end

    it "refuses an opaque scope the original grant did not have, without consuming the token" do
      first = Authly::AccessToken.new("1", "read", subject: "john")

      RefreshSpec.rejected(:invalid_scope) do
        RefreshSpec.refresh(first.refresh_token.not_nil!, scope: "admin")
      end

      RefreshSpec.refresh(first.refresh_token.not_nil!).scope.should eq "read"
    end

    it "keeps the original scope in an opaque replacement through a narrowed rotation" do
      first = Authly::AccessToken.new("1", "read write", subject: "john")
      narrowed = RefreshSpec.refresh(first.refresh_token.not_nil!, scope: "read")

      RefreshSpec.refresh(narrowed.refresh_token.not_nil!).scope.should eq "read write"
    end

    it "refuses an opaque refresh token presented by another client, without consuming it" do
      first = Authly::AccessToken.new("1", "read write", subject: "john")

      RefreshSpec.rejected do
        RefreshSpec.refresh(first.refresh_token.not_nil!, client: "test_client", secret: "test_secret")
      end

      RefreshSpec.refresh(first.refresh_token.not_nil!).sub.should eq "john"
    end

    it "revokes the family of an opaque refresh token and leaves other families alone" do
      mine = Authly::AccessToken.new("1", "read write", subject: "john")
      other = Authly::AccessToken.new("1", "read write", subject: "john")
      second = RefreshSpec.refresh(mine.refresh_token.not_nil!)

      Authly.revoke(mine.refresh_token.not_nil!)

      RefreshSpec.rejected { RefreshSpec.refresh(second.refresh_token.not_nil!) }
      RefreshSpec.refresh(other.refresh_token.not_nil!).sub.should eq "john"
    end

    it "revokes an opaque refresh token's family through /revoke" do
      first = Authly::AccessToken.new("1", "read write", subject: "john")
      second = RefreshSpec.refresh(first.refresh_token.not_nil!)

      RefreshSpec.post("/revoke", {"token" => first.refresh_token.not_nil!}, basic: "1:secret").should eq 200

      RefreshSpec.rejected { RefreshSpec.refresh(second.refresh_token.not_nil!) }
    end

    it "redeems a token from a store that hands back JSON::Any payloads" do
      previous_store = Authly.config.token_store
      Authly.config.token_store = RefreshSpec::JsonAnyStore.new
      begin
        first = Authly::AccessToken.new("1", "read write", subject: "john")

        second = RefreshSpec.refresh(first.refresh_token.not_nil!)

        second.sub.should eq "john"
        RefreshSpec.opaque_payload(second.refresh_token.not_nil!)["scope"].to_s.should eq "read write"
      ensure
        Authly.config.token_store = previous_store
      end
    end

    it "revokes an unknown token without raising when the store reports KeyError" do
      previous_store = Authly.config.token_store
      Authly.config.token_store = RefreshSpec::KeyErrorStore.new
      begin
        Authly.revoke("unknown-token")
        Authly.revoked?("unknown-token").should be_true
      ensure
        Authly.config.token_store = previous_store
      end
    end
  end

  describe "as an access token" do
    it "is refused by the userinfo endpoint" do
      refresh = Authly::AccessToken.new("test_client", "openid profile", subject: "john").refresh_token.not_nil!
      io = IO::Memory.new
      response = HTTP::Server::Response.new(io)
      headers = HTTP::Headers{"Authorization" => "Bearer #{refresh}"}
      Authly::UserInfoHandler.handle(HTTP::Server::Context.new(HTTP::Request.new("GET", "/oauth/userinfo", headers), response))
      response.close
      io.rewind
      io.gets_to_end.should start_with("HTTP/1.1 401")
    end
  end
end
