@load ./conexoes
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/quic
@load base/protocols/ssl

function retain_site_fields(stream: Log::ID, domain_field: string)
    {
    local filter = Log::get_filter(stream, "default");
    filter$include = set("ts", "id.orig_h", "id.resp_h", "id.resp_p", domain_field);
    Log::add_filter(stream, filter);
    Log::set_buf(stream, F);
    }

event zeek_init() &priority=-5
    {
    retain_site_fields(SSL::LOG, "server_name");
    retain_site_fields(QUIC::LOG, "server_name");
    retain_site_fields(HTTP::LOG, "host");
    retain_site_fields(DNS::LOG, "query");
    }
