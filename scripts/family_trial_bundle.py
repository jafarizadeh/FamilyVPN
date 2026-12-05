#!/usr/bin/env python3
"""Render a bounded one-device trial independently of stored owner profiles.

Pure renderer: no secrets generated, network access, reads, writes or starts.
The operator supplies fresh, independently verified trial credentials and CA.
This is not admission, router configuration, certificate issuance or deployment.
"""
import uuid

if __package__:
    from . import prepare_external_pilot as pilot
    from . import external_client_profile as external
else:
    import prepare_external_pilot as pilot
    import external_client_profile as external


def canonical_uuid(value):
    try:
        if isinstance(value,str):
            u=uuid.UUID(value)
            if str(u)==value and u.version==4 and u.variant==uuid.RFC_4122:
                return value
    except (ValueError,TypeError,AttributeError):
        pass
    raise ValueError("Invalid trial device identity")


def render(listen,lan,wan,source,uid,identifier,ca,*,platform,previous_ids,
           runtime_seconds=pilot.DEFAULT_RUNTIME_SECONDS,runtime_dir=None,
           access_policy=pilot.ACCESS_SINGLE_IPV4):
    access_policy=pilot.validate_access_policy(access_policy)
    runtime_seconds=pilot.validate_runtime_seconds(runtime_seconds)
    if access_policy==pilot.ACCESS_PUBLIC_IPV4:
        if source is not None or runtime_seconds!=pilot.EXTENDED_RUNTIME_SECONDS:
            raise ValueError("Authenticated roaming requires an extended trial without a fixed source")
        addr,network,endpoint=pilot.validate_roaming_endpoints(listen,lan,wan)
        peer=None
    else:
        addr,network,endpoint,peer=pilot.validate_endpoints(listen,lan,wan,source)
    if platform not in ("android","ios"):
        raise ValueError("Invalid trial platform")
    ident=canonical_uuid(identifier)
    if not isinstance(previous_ids,(list,tuple)) or len(previous_ids)>256:
        raise ValueError("Invalid excluded identity set")
    excluded={canonical_uuid(v) for v in previous_ids}
    if ident in excluded:
        raise ValueError("Trial identity is not independent")
    rules,blocked=pilot.make_policy(addr,endpoint,peer,uid,access_policy=access_policy)
    runtime_seconds=pilot.validate_runtime_seconds(runtime_seconds)
    firewall,service=pilot.render_units(blocked,runtime_seconds=runtime_seconds,runtime_dir=runtime_dir)
    # Construct the exact reviewed configuration from scratch. No client,
    # inbound or unrelated extra configuration is copied from the LAN stage.
    cfg={
        "log":{"loglevel":"warning","access":"none"},
        "dns":{"servers":["1.1.1.1","1.0.0.1"],"queryStrategy":"UseIPv4"},
        "inbounds":[{"tag":"family-pilot","listen":str(addr),"port":pilot.PORT,"protocol":"vless",
            "settings":{"clients":[{"id":ident}],"decryption":"none"},
            "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"minVersion":"1.2",
                "certificates":[{"certificateFile":str(pilot.BASE/"server.crt"),
                                 "keyFile":str(pilot.BASE/"server.key")}]}}}],
        "outbounds":[{"tag":"direct","protocol":"freedom","settings":{},
            "streamSettings":{"sockopt":{"domainStrategy":"ForceIPv4"}}},
            {"tag":"blocked","protocol":"blackhole"}],
        "routing":{"domainStrategy":"IPOnDemand","rules":[
            {"type":"field","ip":blocked+["::/0"],"outboundTag":"blocked"}]}}
    # Fresh v2 trials share the current external client contract. Historical
    # stage and v1 renderers remain unchanged; runtime still checks full equality.
    profile=external.render_tls(str(endpoint),pilot.PORT,ident,ca,
                                server_name=pilot.CERT_NAME,mode=platform)
    admission={"listen":str(addr),"lan":str(network),"wan":str(endpoint),
               "source":str(peer),"port":pilot.PORT,"platform":platform}
    if access_policy==pilot.ACCESS_PUBLIC_IPV4:
        admission.pop("source")
        admission["access_policy"]=access_policy
    support={}
    if runtime_seconds==pilot.EXTENDED_RUNTIME_SECONDS:
        admission.update(runtime_seconds=runtime_seconds,runtime_dir=runtime_dir)
        support=pilot.render_support_units(runtime_dir)
    return {"admission":admission,"config":cfg,"profile":profile,
            "isolation":rules,"firewall_unit":firewall,"service_unit":service,"support_units":support}
