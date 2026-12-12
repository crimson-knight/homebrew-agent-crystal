# Pinned PGO training workload for agent-crystal-bin (crystal-alpha).
# Uses only zero-C-library standard library modules (Mica Regex/YAML, Beryl TLS/Digest,
# Crystal::BigNum, JSON, HTTP, CSV, URI, HTML, Log, OptionParser) so it compiles cleanly
# inside Homebrew's build sandbox on macOS arm64, Linux arm64, and Linux x86_64.
# Exercises macro expansion, generic instantiation, large class/union hierarchies
# (DispatchPrune and OwnerShapeSharing), serialization, routing, exceptions, fibers,
# Codegen (crystal), and 8-partition release optimization + name-set/record writes.

require "big"
require "base64"
require "csv"
require "digest/sha256"
require "html"
require "http/client"
require "http/server"
require "json"
require "log"
require "option_parser"
require "uri"
require "uuid"
require "yaml"

module PgoWorkload
  enum Role
    Admin
    Editor
    Viewer
    Guest
  end

  enum Status
    Draft
    Published
    Archived
  end

  struct Timestamp
    include JSON::Serializable
    include YAML::Serializable

    getter seconds : Int64
    getter nanos : Int32

    def initialize(@seconds : Int64, @nanos : Int32 = 0)
    end
  end

  abstract class Entity
    abstract def entity_id : Int64
    abstract def summary : String
    abstract def to_row : Array(String)
    abstract def fingerprint : String
  end

  # Generate a realistic fleet of serializable models and polymorphic entities to
  # exercise top-level semantic analysis, macro expansion, union dispatch,
  # DispatchPrune, OwnerShapeSharing, CodeGenVisitor, and 8-partition release emit.
  macro define_models(*names)
    {% for name, idx in names %}
      class {{name.id}} < Entity
        include JSON::Serializable
        include YAML::Serializable

        property id : Int64
        property title : String
        property status : Status = Status::Draft
        property role : Role = Role::Viewer
        property tags : Array(String) = [] of String
        property metadata : Hash(String, String) = {} of String => String
        property created_at : Timestamp = Timestamp.new({{idx + 1_i64}})
        property weight : Float64 = {{idx + 1}}.5
        property score : Int32 = {{idx * 7}}

        def initialize(@id : Int64, @title : String)
        end

        def entity_id : Int64
          @id
        end

        def summary : String
          "{{name.id}}(#{@id}:#{@title}:#{@status}:#{@role}:#{@score})"
        end

        def to_row : Array(String)
          ["{{name.id}}", @id.to_s, @title, @status.to_s, @tags.join("|")]
        end

        def fingerprint : String
          Digest::SHA256.hexdigest("#{summary}:#{@weight}:#{@created_at.seconds}")
        end

        def format_detail(prefix : String) : String
          "#{prefix}/{{name.id}}/#{@id}/#{HTML.escape(@title)}/#{@metadata.size}"
        end
      end
    {% end %}
  end

  define_models(
    Account, Activity, Address, AlertRule, Announcement, ApiKey, Application,
    Article, Attachment, AuditEntry, Badge, BillingCycle, Bookmark, Campaign,
    Category, ChannelItem, Comment, Contact, Coupon, Customer, Dashboard,
    Deployment, Device, Document, DomainRecord, DraftItem, Endpoint, EventLog,
    ExportJob, FeatureFlag, Feedback, Folder, GroupItem, ImportJob, Incident,
    Integration, Invitation, Invoice, JobRun, LabelItem, LicenseKey, MediaAsset,
    Membership, Message, MetricPoint, Milestone, Notification, Order,
    Organization, Payment, Permission, PlanTier, Policy, Product, Profile,
    Project, Quota, ReleaseNote, Report, Review, RoleBinding, Schedule,
    SearchIndex, SecretRef, SessionToken, Setting, Shipment, Snippet,
    Subscription, TagItem, TaskItem, Team, TemplateItem, Ticket, TokenGrant,
    Topic, UsageRecord, UserRecord, Variant, Webhook
  )

  class Repository(T)
    @items = Hash(Int64, T).new

    def store(item : T) : T
      @items[item.entity_id] = item
    end

    def find?(id : Int64) : T?
      @items[id]?
    end

    def select_matching(pattern : Regex) : Array(T)
      result = [] of T
      @items.each_value do |item|
        result << item if pattern.matches?(item.summary)
      end
      result
    end

    def count : Int32
      @items.size
    end

    def summaries : Array(String)
      @items.values.map(&.summary).sort!
    end
  end

  class Router
    alias Handler = Proc(HTTP::Server::Context, Hash(String, String), Nil)

    @routes = [] of Tuple(String, Regex, Handler)

    def add(method : String, pattern : Regex, &block : HTTP::Server::Context, Hash(String, String) -> Nil) : Nil
      @routes << {method, pattern, block}
    end

    def dispatch(context : HTTP::Server::Context) : Bool
      path = context.request.path
      method = context.request.method
      @routes.each do |route_method, regex, handler|
        next unless route_method == method
        if match = regex.match(path)
          params = {} of String => String
          match.named_captures.each do |key, value|
            params[key] = value if value
          end
          handler.call(context, params)
          return true
        end
      end
      false
    end
  end

  macro register_crud_routes(router, *names)
    {% for name, idx in names %}
      {{router}}.add("GET", /\A\/v1\/{{name.id.downcase}}\/(?<id>\d+)\z/) do |context, params|
        item = {{name.id}}.new(params["id"].to_i64, "{{name.id.downcase}}-#{params["id"]}")
        context.response.content_type = "application/json"
        context.response.print(item.to_json)
      end
      {{router}}.add("POST", /\A\/v1\/{{name.id.downcase}}\/(?<slug>[a-z0-9-]+)\z/) do |context, params|
        item = {{name.id}}.new({{idx + 100_i64}}, params["slug"])
        context.response.content_type = "application/x-yaml"
        context.response.print(item.to_yaml)
      end
    {% end %}
  end

  def self.run_pipeline(seed : Int64) : String
    entities = [] of Entity
    {% for name, idx in [
                          Account, Activity, Address, AlertRule, Announcement, ApiKey, Application,
                          Article, Attachment, AuditEntry, Badge, BillingCycle, Bookmark, Campaign,
                          Category, ChannelItem, Comment, Contact, Coupon, Customer, Dashboard,
                          Deployment, Device, Document, DomainRecord, DraftItem, Endpoint, EventLog,
                          ExportJob, FeatureFlag, Feedback, Folder, GroupItem, ImportJob, Incident,
                          Integration, Invitation, Invoice, JobRun, LabelItem, LicenseKey, MediaAsset,
                          Membership, Message, MetricPoint, Milestone, Notification, Order,
                          Organization, Payment, Permission, PlanTier, Policy, Product, Profile,
                          Project, Quota, ReleaseNote, Report, Review, RoleBinding, Schedule,
                          SearchIndex, SecretRef, SessionToken, Setting, Shipment, Snippet,
                          Subscription, TagItem, TaskItem, Team, TemplateItem, Ticket, TokenGrant,
                          Topic, UsageRecord, UserRecord, Variant, Webhook,
                        ] %}
      entities << {{name.id}}.new(seed + {{idx + 1}}, "{{name.id.downcase}}-#{seed}")
    {% end %}

    account_repo = Repository(Account).new
    order_repo = Repository(Order).new
    product_repo = Repository(Product).new
    invoice_repo = Repository(Invoice).new
    ticket_repo = Repository(Ticket).new

    csv_text = CSV.build do |csv|
      entities.each do |entity|
        case entity
        when Account
          entity.tags << "v1" << "release"
          entity.metadata["escaped"] = HTML.escape(entity.title)
          account_repo.store(Account.from_json(entity.to_json))
        when Order
          order_repo.store(Order.from_yaml(entity.to_yaml))
        when Product
          product_repo.store(Product.from_json(entity.to_json))
        when Invoice
          invoice_repo.store(Invoice.from_yaml(entity.to_yaml))
        when Ticket
          ticket_repo.store(Ticket.from_json(entity.to_json))
        end
        csv.row(entity.to_row)
      end
    end

    big_value = (BigInt.new(seed + 3) ** 32) + BigInt.new(entities.size)
    big_dec = BigDecimal.new("12345.6789") * BigDecimal.new(entities.size)
    uri = URI.parse("https://example.invalid/api/v1/items?q=#{URI.encode_www_form(entities.first.summary)}")
    tls_context = HTTP::Client::TLSClientContext.new

    router = Router.new
    register_crud_routes(
      router,
      Account, Article, BillingCycle, Campaign, Customer, Deployment, Document,
      EventLog, FeatureFlag, Invoice, JobRun, MediaAsset, Membership, Notification,
      Order, Organization, Payment, Product, Project, Report, SessionToken,
      Subscription, TaskItem, Team, Ticket, UserRecord, Webhook
    )

    channel = Channel(String).new(4)
    spawn do
      channel.send(Digest::SHA256.hexdigest(csv_text))
    end
    spawn do
      channel.send(Base64.strict_encode(uri.to_s))
    end

    parts = [channel.receive, channel.receive].sort!
    token = UUID.random.to_s
    digests = entities.map(&.fingerprint).first(4).join(",")
    "#{parts.join(":")}:#{big_value}:#{big_dec}:#{account_repo.count}:#{order_repo.count}:#{product_repo.count}:#{invoice_repo.count}:#{ticket_repo.count}:#{tls_context.class}:#{token.size}:#{digests.size}"
  end
end

verbose = false
seed = 42_i64
OptionParser.parse do |parser|
  parser.on("-v", "--verbose", "Print verbose summary") { verbose = true }
  parser.on("-s SEED", "--seed=SEED", "Seed value") { |value| seed = value.to_i64 }
end

output = PgoWorkload.run_pipeline(seed)
puts output if verbose || ARGV.empty?
