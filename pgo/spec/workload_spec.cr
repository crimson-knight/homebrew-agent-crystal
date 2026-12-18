require "spec"
require "../workload"

describe PgoWorkload::Timestamp do
  describe ".new" do
    it "keeps the seconds and defaults the sub-second part to zero" do
      timestamp = PgoWorkload::Timestamp.new(-1_i64)
      timestamp.seconds.should eq(-1_i64)
      timestamp.nanos.should eq(0_u32)
    end

    context "at the boundary: the largest sub-second part" do
      it "accepts 999_999_999 nanoseconds" do
        PgoWorkload::Timestamp.new(1_i64, 999_999_999_u32).nanos.should eq(999_999_999_u32)
      end
    end

    context "just past the boundary: a whole second of nanoseconds" do
      it "refuses 1_000_000_000 nanoseconds" do
        expect_raises(ArgumentError, "Nanoseconds exceed 999999999") do
          PgoWorkload::Timestamp.new(1_i64, 1_000_000_000_u32)
        end
      end
    end
  end

  describe ".from_json" do
    it "accepts the largest sub-second part and refuses one more" do
      PgoWorkload::Timestamp.from_json(%({"seconds":1,"nanos":999999999})).nanos.should eq(999_999_999_u32)
      expect_raises(ArgumentError, "Nanoseconds exceed 999999999") do
        PgoWorkload::Timestamp.from_json(%({"seconds":1,"nanos":1000000000}))
      end
    end

    it "refuses a negative or missing sub-second part" do
      expect_raises(JSON::SerializableError, "Can't read UInt32") do
        PgoWorkload::Timestamp.from_json(%({"seconds":1,"nanos":-1}))
      end
      expect_raises(JSON::SerializableError, "Missing JSON attribute: nanos") do
        PgoWorkload::Timestamp.from_json(%({"seconds":1}))
      end
    end
  end

  describe ".from_yaml" do
    it "refuses a whole second of nanoseconds" do
      expect_raises(ArgumentError, "Nanoseconds exceed 999999999") do
        PgoWorkload::Timestamp.from_yaml("seconds: 1\nnanos: 1000000000\n")
      end
    end
  end
end

describe PgoWorkload::Account do
  describe "#format_detail" do
    it "escapes the title and reports the number of distinct metadata keys" do
      account = PgoWorkload::Account.new(UInt64::MAX, %(<Ada & "O'Neil">))
      account.collection_of_metadata["tag"] = "v1"
      account.collection_of_metadata["tag"] = "v2"
      account.collection_of_metadata["owner"] = "Ada"
      account.format_detail("/v1").should eq("/v1/Account/18446744073709551615/&lt;Ada &amp; &quot;O&#39;Neil&quot;&gt;/2")
    end

    it "preserves empty segments and counts absent metadata as zero" do
      PgoWorkload::Account.new(0_u64, "").format_detail("").should eq("/Account/0//0")
    end
  end

  it "preserves tags and metadata across a JSON round trip" do
    account = PgoWorkload::Account.new(1_u64, "Profile")
    account.list_of_tags << "v1"
    account.collection_of_metadata["owner"] = "Ada"
    restored = PgoWorkload::Account.from_json(account.to_json)
    restored.list_of_tags.should eq(["v1"])
    restored.collection_of_metadata["owner"].should eq("Ada")
    restored.to_row.last.should eq("v1")
  end

  it "stores its role and status in one byte each" do
    sizeof(PgoWorkload::Role).should eq(1)
    sizeof(PgoWorkload::Status).should eq(1)
    PgoWorkload::Account.new(1_u64, "Ada").summary.should eq("Account(1:Ada:Draft:Viewer:0)")
  end
end

describe PgoWorkload::Repository do
  describe "#count" do
    it "counts distinct IDs before, during and after a replacement" do
      repository = PgoWorkload::Repository(PgoWorkload::Account).new
      repository.count.should eq(0_u32)
      repository.store_entity(PgoWorkload::Account.new(UInt64::MAX, "Last"))
      repository.count.should eq(1_u32)
      repository.store_entity(PgoWorkload::Account.new(UInt64::MAX, "Updated"))
      repository.count.should eq(1_u32)
      repository.store_entity(PgoWorkload::Account.new(0_u64, "First"))
      repository.count.should eq(2_u32)
    end
  end

  describe "#find_entity_by_id" do
    it "distinguishes the maximum ID from its missing neighbor and returns the latest record" do
      repository = PgoWorkload::Repository(PgoWorkload::Account).new
      repository.find_entity_by_id(UInt64::MAX).should be_nil
      account = PgoWorkload::Account.new(UInt64::MAX, "Last")
      repository.store_entity(account)
      repository.find_entity_by_id(UInt64::MAX).should eq(account)
      repository.find_entity_by_id(UInt64::MAX - 1_u64).should be_nil
      replacement = PgoWorkload::Account.new(UInt64::MAX, "Updated")
      repository.store_entity(replacement)
      repository.find_entity_by_id(UInt64::MAX).should eq(replacement)
    end

    it "finds the zero ID" do
      repository = PgoWorkload::Repository(PgoWorkload::Account).new
      account = PgoWorkload::Account.new(0_u64, "First")
      repository.store_entity(account)
      repository.find_entity_by_id(0_u64).should eq(account)
      repository.find_entity_by_id(1_u64).should be_nil
    end
  end

  describe "#select_matching_entities" do
    it "matches whole summaries in insertion order and excludes a near miss" do
      repository = PgoWorkload::Repository(PgoWorkload::Account).new
      pattern = /\AAccount\(\d+:Ada:Draft:Viewer:0\)\z/
      repository.select_matching_entities(pattern).should be_empty
      first = PgoWorkload::Account.new(3_u64, "Ada")
      last = PgoWorkload::Account.new(1_u64, "Ada")
      repository.store_entity(first)
      repository.store_entity(PgoWorkload::Account.new(2_u64, "Adam"))
      repository.store_entity(last)
      repository.select_matching_entities(pattern).should eq([first, last])
      repository.select_matching_entities(/:Archived:/).should be_empty
    end
  end

  describe "#list_of_summaries" do
    it "sorts by the complete summary even when numeric and insertion order differ" do
      repository = PgoWorkload::Repository(PgoWorkload::Account).new
      repository.list_of_summaries.should be_empty
      repository.store_entity(PgoWorkload::Account.new(2_u64, "Ada"))
      repository.list_of_summaries.should eq(["Account(2:Ada:Draft:Viewer:0)"])
      repository.store_entity(PgoWorkload::Account.new(10_u64, "Zoe"))
      repository.list_of_summaries.should eq(["Account(10:Zoe:Draft:Viewer:0)", "Account(2:Ada:Draft:Viewer:0)"])
    end
  end
end

# Exercise the same route generator as the training pipeline.
module PgoWorkload
  def self.dispatch_test_request(method : String, path : String) : Tuple(Bool, Int32, String?, String)
    router = Router.new
    register_crud_routes(router, Account, Article)
    output = IO::Memory.new
    response = HTTP::Server::Response.new(output)
    context = HTTP::Server::Context.new(HTTP::Request.new(method, path), response)
    matched = router.dispatch_request?(context)
    response.close
    {matched, response.status_code, response.headers["Content-Type"]?, output.to_s.partition("\r\n\r\n")[2]}
  end
end

describe PgoWorkload::Router do
  describe "#dispatch_request?" do
    context "at the boundary: zero and the largest UInt64 ID" do
      it "serializes the generated GET" do
        [0_u64, UInt64::MAX].each do |id|
          account = PgoWorkload::Account.new(id, "account-#{id}")
          PgoWorkload.dispatch_test_request("GET", "/v1/account/#{id}").should eq(
            {true, 200, "application/json", account.to_json})
        end
      end
    end

    context "just past the boundary: a decimal ID above UInt64::MAX" do
      it "responds with a bad request" do
        ["18446744073709551616", "9" * 1024].each do |id|
          PgoWorkload.dispatch_test_request("GET", "/v1/account/#{id}").should eq(
            {true, 400, "text/plain", "400 Bad Request\n"})
        end
      end
    end

    it "serializes a generated POST with the correct route index and slug" do
      article = PgoWorkload::Article.new(101_u64, "a-1")
      PgoWorkload.dispatch_test_request("POST", "/v1/article/a-1").should eq(
        {true, 200, "application/x-yaml", article.to_yaml})
    end

    it "leaves missing, malformed and unmatched routes untouched" do
      [{"GET", "/v1/account/"}, {"GET", "/v1/account/-1"}, {"GET", "/v1/account/1x"},
       {"POST", "/v1/article/"}, {"POST", "/v1/article/a_1"}, {"PUT", "/v1/article/1"},
       {"GET", "/v1/unknown/1"}].each do |method, path|
        PgoWorkload.dispatch_test_request(method, path).should eq({false, 200, nil, ""})
      end
    end

    it "reports whether the registered handler ran" do
      router = PgoWorkload::Router.new
      request = HTTP::Request.new("GET", "/item/7")
      response = HTTP::Server::Response.new(IO::Memory.new)
      context = HTTP::Server::Context.new(request, response)
      router.dispatch_request?(context).should be_false
      matched_id = ""
      router.register_route("GET", /\A\/item\/(?<id>\d+)\z/) do |_, params|
        matched_id = params["id"]
      end
      router.dispatch_request?(context).should be_true
      matched_id.should eq("7")
    end
  end
end

describe PgoWorkload do
  describe ".build_entities_from_seed" do
    context "at the boundary: the smallest seed" do
      it "assigns the first model ID 1 and the last model ID 80" do
        list_of_entities = PgoWorkload.build_entities_from_seed(0_u64)
        list_of_entities.size.should eq(80)
        list_of_entities.first.entity_id.should eq(1_u64)
        list_of_entities.last.entity_id.should eq(80_u64)
      end
    end

    context "at the boundary: the largest seed" do
      it "assigns the last model UInt64::MAX" do
        PgoWorkload::MAX_SEED.should eq(18_446_744_073_709_551_535_u64)
        list_of_entities = PgoWorkload.build_entities_from_seed(PgoWorkload::MAX_SEED)
        list_of_entities.size.should eq(80)
        list_of_entities.last.entity_id.should eq(UInt64::MAX)
      end
    end

    context "just past the boundary: one above the largest seed" do
      it "refuses the seed before constructing any entities" do
        expect_raises(ArgumentError, "Seed exceeds 18446744073709551535") do
          PgoWorkload.build_entities_from_seed(18_446_744_073_709_551_536_u64)
        end
      end
    end
  end
end
