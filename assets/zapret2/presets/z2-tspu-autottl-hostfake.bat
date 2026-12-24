@echo off
chcp 65001 > nul
:: 65001 - UTF-8

cd /d "%~dp0"
call service.bat status_zapret
call service.bat check_updates
call service.bat load_game_filter
call service.bat load_youtube_ws
call service.bat load_user_lists
echo:

set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
set "LUA=%~dp0lua\"
cd /d %BIN%

start "zapret: %~n0" /min "%BIN%winws2.exe" --wf-tcp-out=80,443,2053,2083,2087,2096,8443,%GameFilterTCP% --wf-tcp-in=80,443,2053,2083,2087,2096,8443 --wf-udp-out=443,19294-19344,50000-65535,%GameFilterUDP% %YoutubeWSOptions% ^

--lua-init=@"%LUA%blobs.lua" ^
--lua-init=@"%LUA%zapret-lib.lua" ^
--lua-init=@"%LUA%zapret-antidpi.lua" ^

--template=i ^
--ipset-exclude="%LISTS%ipset-exclude.txt" --ipset-exclude="%LISTS%ipset-exclude-user.txt" ^
--new ^

--template=h ^
--hostlist-exclude="%LISTS%list-exclude.txt" --hostlist-exclude="%LISTS%list-exclude-user.txt" ^
--import=i ^
--new ^

%YoutubeWSProfile% ^
--name="Domain Quic" ^
--filter-udp=443 ^
--hostlist="%LISTS%list-general.txt"         --hostlist="%LISTS%list-general-user.txt" ^
--import=h ^
--payload=quic_initial ^
--lua-desync=fake:blob=quic_google2:repeats=6 ^
--lua-desync=fake:blob=quic_google3:repeats=2 ^
--lua-desync=udplen:increment=32:min=1200:max=1300 ^
--new ^

--name="Discord Voice" ^
--filter-udp=19294-19344,50000-65535 ^
--filter-l7=discord,stun ^
--payload=discord_ip_discovery,stun ^
--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=10:ip_id=zero ^
--new ^

--name="Discord Stream" ^
--filter-udp=19294-19344,50000-65535 ^
--filter-l7=unknown ^
--out-range=-n16 ^
--payload=unknown ^
--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=10:ip_id=zero ^
--new ^

--name="Telegram WS" ^
--filter-tcp=443 ^
--hostlist-domains=web.telegram.org,telegram.org,t.me ^
--import=h ^
--payload=tls_client_hello ^
--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=max.ru:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=6 ^
--lua-desync=hostfakesplit:host=max.ru:midhost=midsld:disorder_after=endhost+4:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=4 ^
--new ^

--name="Discord Media" ^
--filter-tcp=2053,2083,2087,2096,8443 ^
--hostlist-domains=discord.media ^
--payload=tls_client_hello ^
--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=max.ru:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=6 ^
--lua-desync=hostfakesplit:host=max.ru:midhost=midsld:disorder_after=endhost+4:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=4 ^
--new ^

--name="Youtube" ^
--filter-tcp=443 ^
--hostlist="%LISTS%list-google.txt" ^
--payload=tls_client_hello ^
--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=max.ru:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=6 ^
--lua-desync=hostfakesplit:host=max.ru:midhost=midsld:disorder_after=endhost+4:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=4 ^
--new ^

--name="Domain TLS" ^
--filter-tcp=80,443 ^
--hostlist="%LISTS%list-general.txt"         --hostlist="%LISTS%list-general-user.txt" ^
--import=h ^
--payload=tls_client_hello ^
--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=max.ru:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=6 ^
--lua-desync=hostfakesplit:host=max.ru:midhost=midsld:disorder_after=endhost+4:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=4 ^
--payload=http_req ^
--lua-desync=hostfakesplit:host=max.ru:midhost=midsld:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=4 ^
--new ^

--name="IP Quic" ^
--filter-udp=443 ^
--ipset="%LISTS%ipset-all.txt" ^
--import=h ^
--payload=quic_initial ^
--lua-desync=fake:blob=quic_google2:repeats=6 ^
--lua-desync=fake:blob=quic_google3:repeats=2 ^
--lua-desync=udplen:increment=32:min=1200:max=1300 ^
--new ^

--name="IP TLS" ^
--filter-tcp=80,443,8443 ^
--ipset="%LISTS%ipset-all.txt" ^
--import=h ^
--payload=tls_client_hello ^
--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=max.ru:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=6 ^
--lua-desync=hostfakesplit:host=max.ru:midhost=midsld:disorder_after=endhost+4:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=4 ^
--payload=http_req ^
--lua-desync=hostfakesplit:host=max.ru:midhost=midsld:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:ip_id=zero:repeats=4 ^
--new ^

--name="GameFilter TCP" ^
--filter-tcp=%GameFilterTCP% ^
--ipset="%LISTS%ipset-all.txt" ^
--import=i ^
--out-range=-n3 ^
--payload=all ^
--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:payload=all ^
--new ^

--name="GameFilter UDP" ^
--filter-udp=%GameFilterUDP% ^
--ipset="%LISTS%ipset-all.txt" ^
--import=i ^
--out-range=-n4 ^
--payload=all ^
--lua-desync=fake:blob=ACTIVE_GAME:repeats=10:payload=all
