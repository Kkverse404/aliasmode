import { describe, expect, test } from "bun:test";
import { parseProxyReplacementCsv, ProxyReplacementInputError } from "./proxy-replacements.ts";

describe("proxy replacement CSV parsing", () => {
  test("parses BOM, CRLF, quoted fields, commas, and escaped quotes", () => {
    const csv = "\uFEFFusername,type,host,port,user,pass,expectedVersion\r\n" +
      '"account,one",SOCKS5,"[2001:db8::1]",01080,"proxy,user","p,a""ss",7\r\n';

    expect(parseProxyReplacementCsv(csv) as unknown).toEqual([{
      username: "account,one",
      proxy: {
        type: "SOCKS5",
        host: "[2001:db8::1]",
        port: "01080",
        user: "proxy,user",
        pass: 'p,a"ss',
      },
      expectedVersion: 7,
    }]);
  });

  test("rejects malformed CSV and invalid selector headers without exposing records", () => {
    const cases = [
      'username,type,host,port,user,pass\n"private-record,http,host,80,,',
      "type,host,port,user,pass\nhttp,host,80,,",
      "username,profileId,type,host,port,user,pass\nuser,id,http,host,80,,",
      "username,type,host,port,user,pass,extra\nuser,http,host,80,,,secret-value",
      "username,type,host,port,user,pass\n",
    ];
    for (const csv of cases) {
      expect(() => parseProxyReplacementCsv(csv)).toThrow(ProxyReplacementInputError);
      try {
        parseProxyReplacementCsv(csv);
      } catch (error) {
        expect(String(error)).not.toContain("private-record");
        expect(String(error)).not.toContain("secret-value");
      }
    }
  });
});
