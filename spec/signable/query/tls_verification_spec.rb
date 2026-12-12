require "openssl"
require "socket"
require "spec_helper"

# Spec for TLS certificate verification on Signable API calls.
#
# These examples fail while Signable::Query::Client disables certificate
# verification. They pass once that client rejects untrusted certificates
# before transmitting the API key.
#
# Not covered here, because those paths never open a TLS connection:
# - Signable::Query::Client#delete and Signable::Contact#delete raise
#   NameError on the misspelled parameter before any request.
# - Signable::Envelope#update, Signable::Envelope#delete,
#   Signable::Template#save, Signable::Template#update, and
#   Signable::Template#delete raise before calling the client.
RSpec.describe "Signable API TLS certificate verification" do
  PLACEHOLDER_API_KEY = "placeholder-api-key"

  class UntrustedCertificateServer
    attr_reader :port, :requests

    def initialize
      @requests = []
      @mutex = Mutex.new
      key = OpenSSL::PKey::RSA.new(2048)
      certificate = OpenSSL::X509::Certificate.new
      certificate.version = 2
      certificate.serial = 1
      name = OpenSSL::X509::Name.parse("/CN=untrusted.invalid")
      certificate.subject = name
      certificate.issuer = name
      certificate.public_key = key.public_key
      certificate.not_before = Time.now - 3600
      certificate.not_after = Time.now + 3600
      certificate.sign(key, OpenSSL::Digest::SHA256.new)

      @tcp = TCPServer.new("127.0.0.1", 0)
      @port = @tcp.addr[1]
      context = OpenSSL::SSL::SSLContext.new
      context.cert = certificate
      context.key = key
      @ssl = OpenSSL::SSL::SSLServer.new(@tcp, context)
      @accepting = true
      @thread = Thread.new { accept_loop }
    end

    def drain
      @mutex.synchronize { @requests.clear }
    end

    def stop
      @accepting = false
      @tcp.close rescue nil
      @thread&.kill
      @thread&.join(1)
    end

    private

    def accept_loop
      while @accepting
        begin
          client = @ssl.accept
        rescue OpenSSL::SSL::SSLError, IOError, Errno::EBADF, Errno::ECONNRESET
          next
        end

        begin
          record_request(client)
          body = "{}"
          client.write(
            "HTTP/1.1 200 OK\r\n" \
            "Content-Type: application/json\r\n" \
            "Content-Length: #{body.bytesize}\r\n" \
            "Connection: close\r\n\r\n" \
            "#{body}"
          )
        rescue OpenSSL::SSL::SSLError, EOFError, IOError, Errno::ECONNRESET
          # The client closed the handshake before sending an HTTP request.
        ensure
          client.close rescue nil
        end
      end
    end

    def record_request(client)
      buffer = +""
      until buffer.include?("\r\n\r\n")
        buffer << client.readpartial(4096)
      end
      headers, rest = buffer.split("\r\n\r\n", 2)
      length = headers[/^Content-Length:\s*(\d+)/i, 1]
      remaining = length ? length.to_i - rest.bytesize : 0
      while remaining > 0
        chunk = client.readpartial(remaining)
        rest << chunk
        remaining -= chunk.bytesize
      end
      @mutex.synchronize { @requests << "#{headers}\r\n\r\n#{rest}" }
    end
  end

  before(:all) do
    @server = UntrustedCertificateServer.new
  end

  after(:all) do
    @server.stop
  end

  before do
    Signable::Query::Client.default_options.clear
    [Signable::Contact, Signable::Envelope, Signable::Template].each do |model|
      model.remove_instance_variable(:@client) if model.instance_variable_defined?(:@client)
    end
    Signable.configure do |config|
      config.base_url = "127.0.0.1:#{@server.port}"
      config.api_key = PLACEHOLDER_API_KEY
    end
    @server.drain
  end

  def expect_untrusted_certificate_rejected
    error = nil
    begin
      yield
    rescue StandardError => raised
      error = raised
    end

    sent = @server.requests.dup
    authorization = "Basic " + ["#{Signable.configuration.api_key}:"].pack("m0")
    api_key_sent = sent.any? { |raw| raw.include?("Authorization: #{authorization}") }
    if !sent.empty? || api_key_sent
      raise RSpec::Expectations::ExpectationNotMetError,
        "untrusted certificate was accepted (requests=#{sent.size}, api_key_sent=#{api_key_sent})"
    end

    expect(error).to be_a(OpenSSL::SSL::SSLError)
    expect(error.message).to match(/certificate verify failed/)
  end

  describe Signable::Query::Client do
    it "rejects an untrusted certificate for GET all before sending the API key" do
      expect_untrusted_certificate_rejected do
        described_class.new.all("contacts", 0, 10)
      end
    end

    it "rejects an untrusted certificate for GET find before sending the API key" do
      expect_untrusted_certificate_rejected do
        described_class.new.find("contacts", "1")
      end
    end

    it "rejects an untrusted certificate for POST create before sending the API key" do
      contact = Signable::Contact.new(name: "Ada", email: "ada@example.test")
      expect_untrusted_certificate_rejected do
        described_class.new.create("contacts", contact)
      end
    end

    it "rejects an untrusted certificate for PUT update before sending the API key" do
      contact = Signable::Contact.new(id: "1", name: "Ada", email: "ada@example.test")
      expect_untrusted_certificate_rejected do
        described_class.new.update("contacts", "1", contact)
      end
    end

    it "rejects an untrusted certificate for PUT cancel before sending the API key" do
      expect_untrusted_certificate_rejected do
        described_class.new.cancel("envelopes", "fingerprint")
      end
    end
  end

  describe Signable::Contact do
    it "rejects an untrusted certificate when listing contacts" do
      expect_untrusted_certificate_rejected { described_class.all }
    end

    it "rejects an untrusted certificate when loading a contact" do
      expect_untrusted_certificate_rejected { described_class.find("1") }
    end

    it "rejects an untrusted certificate when creating a contact" do
      contact = described_class.new(name: "Ada", email: "ada@example.test")
      expect_untrusted_certificate_rejected { contact.save }
    end

    it "rejects an untrusted certificate when updating a contact" do
      contact = described_class.new(id: "1", name: "Ada", email: "ada@example.test")
      expect_untrusted_certificate_rejected { contact.save }
    end
  end

  describe Signable::Envelope do
    it "rejects an untrusted certificate when saving an envelope" do
      envelope = described_class.new(title: "Agreement")
      expect_untrusted_certificate_rejected { envelope.save }
    end

    it "rejects an untrusted certificate when cancelling an envelope" do
      envelope = described_class.new(title: "Agreement", fingerprint: "fingerprint")
      expect_untrusted_certificate_rejected { envelope.cancel }
    end
  end

  describe Signable::Template do
    it "rejects an untrusted certificate when listing templates" do
      expect_untrusted_certificate_rejected { described_class.all }
    end

    it "rejects an untrusted certificate when loading a template" do
      expect_untrusted_certificate_rejected { described_class.find("fingerprint") }
    end
  end
end
