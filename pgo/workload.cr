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

# Training models, storage, routing and pipeline for the pinned PGO workload.
module PgoWorkload
  # Access level stored on every generated model.
  enum Role : UInt8
    Admin
    Editor
    Viewer
    Guest
  end

  # Publication state stored on every generated model.
  enum Status : UInt8
    Draft
    Published
    Archived
  end

  # A point in time as seconds from the Unix epoch plus a sub-second part.
  struct Timestamp
    include JSON::Serializable
    include YAML::Serializable

    # The largest sub-second part, one nanosecond short of a whole second.
    MAX_NANOS = 999_999_999_u32

    getter seconds : Int64
    getter nanos : UInt32

    # Raises `ArgumentError` when *nanos* exceeds `MAX_NANOS`.
    def initialize(@seconds : Int64, @nanos : UInt32 = 0_u32)
      after_initialize
    end

    # Applies the same `MAX_NANOS` check to JSON and YAML input.
    protected def after_initialize : Nil
      raise ArgumentError.new("Nanoseconds exceed #{MAX_NANOS}") if @nanos > MAX_NANOS
    end
  end

  # The shared interface of every generated model.
  abstract class Entity
    abstract def entity_id : UInt64
    abstract def summary : String
    abstract def to_row : Array(String)
    abstract def fingerprint : String
  end

  # Generate a realistic fleet of serializable models and polymorphic entities to
  # exercise top-level semantic analysis, macro expansion, union dispatch,
  # DispatchPrune, OwnerShapeSharing, CodeGenVisitor, and 8-partition release emit.
  macro define_models(*names)
    # The last generated ID adds one offset per model. Keep the limit and the
    # factory on the same roster so adding a model updates the bound too.
    MAX_SEED = UInt64::MAX - {{ names.size }}

    # Builds one model per name with IDs from `seed + 1`. Raises `ArgumentError` above `MAX_SEED`.
    def self.build_entities_from_seed(seed : UInt64) : Array(Entity)
      raise ArgumentError.new("Seed exceeds #{MAX_SEED}") if seed > MAX_SEED

      list_of_entities = [] of Entity
      {% for name, idx in names %}
        list_of_entities << {{ name.id }}.new(seed + {{ idx + 1 }}, "{{ name.id.downcase }}-#{seed}")
      {% end %}
      list_of_entities
    end

    {% for name, idx in names %}
      class {{ name.id }} < Entity
        include JSON::Serializable
        include YAML::Serializable

        property id : UInt64
        property title : String
        property status : Status = Status::Draft
        property role : Role = Role::Viewer
        property list_of_tags : Array(String) = [] of String
        property collection_of_metadata : Hash(String, String) = {} of String => String
        property created_at : Timestamp = Timestamp.new({{ idx + 1_i64 }})
        property weight : Float64 = {{ idx + 1 }}.5
        property score : UInt16 = {{ idx * 7 }}_u16

        def initialize(@id : UInt64, @title : String)
        end

        def entity_id : UInt64
          @id
        end

        def summary : String
          "{{ name.id }}(#{@id}:#{@title}:#{@status}:#{@role}:#{@score})"
        end

        def to_row : Array(String)
          ["{{ name.id }}", @id.to_s, @title, @status.to_s, @list_of_tags.join("|")]
        end

        def fingerprint : String
          Digest::SHA256.hexdigest("#{summary}:#{@weight}:#{@created_at.seconds}")
        end

        def format_detail(prefix : String) : String
          "#{prefix}/{{ name.id }}/#{@id}/#{HTML.escape(@title)}/#{@collection_of_metadata.size}"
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

  # Keeps the latest record for each entity ID.
  class Repository(T)
    @collection_of_items = Hash(UInt64, T).new

    def store_entity(entity_record : T) : T
      @collection_of_items[entity_record.entity_id] = entity_record
    end

    def find_entity_by_id(id : UInt64) : T?
      @collection_of_items[id]?
    end

    def select_matching_entities(pattern : Regex) : Array(T)
      list_of_matches = [] of T
      @collection_of_items.each_value do |entity_record|
        list_of_matches << entity_record if pattern.matches?(entity_record.summary)
      end
      list_of_matches
    end

    # The number of distinct entity IDs stored.
    def count : UInt32
      @collection_of_items.size.to_u32
    end

    def list_of_summaries : Array(String)
      @collection_of_items.values.map(&.summary).sort!
    end
  end

  # Runs the first route, in registration order, whose method and pattern match a request.
  # The training router holds a fixed set of 54 routes, so a linear scan is enough.
  class Router
    alias Handler = Proc(HTTP::Server::Context, Hash(String, String), Nil)

    @list_of_routes = [] of Tuple(String, Regex, Handler)

    def register_route(method : String, pattern : Regex, &block : HTTP::Server::Context, Hash(String, String) -> Nil) : Nil
      @list_of_routes << {method, pattern, block}
    end

    def dispatch_request?(context : HTTP::Server::Context) : Bool
      path = context.request.path
      method = context.request.method
      @list_of_routes.each do |route_method, regex, handler|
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
      {{ router }}.register_route("GET", /\A\/v1\/{{ name.id.downcase }}\/(?<id>\d+)\z/) do |context, params|
        if id = params["id"].to_u64?
          entity_record = {{ name.id }}.new(id, "{{ name.id.downcase }}-#{params["id"]}")
          context.response.content_type = "application/json"
          context.response.print(entity_record.to_json)
        else
          context.response.respond_with_status(HTTP::Status::BAD_REQUEST)
        end
      end
      {{ router }}.register_route("POST", /\A\/v1\/{{ name.id.downcase }}\/(?<slug>[a-z0-9-]+)\z/) do |context, params|
        entity_record = {{ name.id }}.new({{ idx + 100 }}_u64, params["slug"])
        context.response.content_type = "application/x-yaml"
        context.response.print(entity_record.to_yaml)
      end
    {% end %}
  end

  private def self.spawn_training_worker(job : String, results : Channel(String | Exception), &compute : -> String) : Nil
    spawn(name: job) do
      outcome = begin
        compute.call
      rescue error : Exception
        error
      end
      results.send(outcome)
    end
  end

  # Runs one training pass and returns its summary line.
  def self.run_pipeline(seed : UInt64) : String
    list_of_entities = build_entities_from_seed(seed)

    account_repo = Repository(Account).new
    order_repo = Repository(Order).new
    product_repo = Repository(Product).new
    invoice_repo = Repository(Invoice).new
    ticket_repo = Repository(Ticket).new

    csv_text = CSV.build do |csv|
      list_of_entities.each do |entity|
        case entity
        when Account
          entity.list_of_tags << "v1" << "release"
          entity.collection_of_metadata["escaped"] = HTML.escape(entity.title)
          account_repo.store_entity(Account.from_json(entity.to_json))
        when Order
          order_repo.store_entity(Order.from_yaml(entity.to_yaml))
        when Product
          product_repo.store_entity(Product.from_json(entity.to_json))
        when Invoice
          invoice_repo.store_entity(Invoice.from_yaml(entity.to_yaml))
        when Ticket
          ticket_repo.store_entity(Ticket.from_json(entity.to_json))
        end
        csv.row(entity.to_row)
      end
    end

    big_value = (BigInt.new(seed + 3) ** 32) + BigInt.new(list_of_entities.size)
    big_dec = BigDecimal.new("12345.6789") * BigDecimal.new(list_of_entities.size)
    uri = URI.parse("https://example.invalid/api/v1/items?q=#{URI.encode_www_form(list_of_entities.first.summary)}")
    tls_context = HTTP::Client::TLSClientContext.new

    router = Router.new
    register_crud_routes(
      router,
      Account, Article, BillingCycle, Campaign, Customer, Deployment, Document,
      EventLog, FeatureFlag, Invoice, JobRun, MediaAsset, Membership, Notification,
      Order, Organization, Payment, Product, Project, Report, SessionToken,
      Subscription, TaskItem, Team, Ticket, UserRecord, Webhook
    )

    # Each worker can finish even if its peer failed and the caller already raised.
    results = Channel(String | Exception).new(2)
    spawn_training_worker("Hash training CSV", results) { Digest::SHA256.hexdigest(csv_text) }
    spawn_training_worker("Encode training URI", results) { Base64.strict_encode(uri.to_s) }
    list_of_parts = Array(String).new(2) do
      result = results.receive
      raise result if result.is_a?(Exception)
      result
    end
    list_of_parts.sort!
    token = UUID.random.to_s
    digests = list_of_entities.map(&.fingerprint).first(4).join(",")
    "#{list_of_parts.join(":")}:#{big_value}:#{big_dec}:#{account_repo.count}:#{order_repo.count}:#{product_repo.count}:#{invoice_repo.count}:#{ticket_repo.count}:#{tls_context.class}:#{token.size}:#{digests.size}"
  end
end

{% unless flag?(:workload_spec) %}
  verbose = false
  seed = 42_u64
  seed_error = "Seed must be an integer from 0 through #{PgoWorkload::MAX_SEED}."
  OptionParser.parse do |parser|
    parser.on("-v", "--verbose", "Print verbose summary") { verbose = true }
    parser.missing_option { abort(seed_error, 2) }
    parser.on("-s SEED", "--seed=SEED", "Seed value") do |value|
      parsed_seed = value.to_u64?
      abort(seed_error, 2) unless parsed_seed && parsed_seed <= PgoWorkload::MAX_SEED
      seed = parsed_seed
    end
  end

  output = PgoWorkload.run_pipeline(seed)
  puts output if verbose || ARGV.empty?
{% end %}
