with Interfaces.C;
with Ada.Text_IO; use Ada.Text_IO;
with RSPA_Format; use RSPA_Format;
with Sodium_Provider; use Sodium_Provider;
with System;

procedure Provider_Vectors is
   use type Byte, Status, Length;
   function Init return Status
     with Import, Convention => C, External_Name => "sodium_init";
   function HMAC (Tag, Input : System.Address; Size : Length; K : System.Address) return Status
     with Import, Convention => C, External_Name => "crypto_auth_hmacsha512256";
   function Verify_HMAC (Tag, Input : System.Address; Size : Length; K : System.Address) return Status
     with Import, Convention => C, External_Name => "crypto_auth_hmacsha512256_verify";

   --  Primitive-only KATs call the C decryption API directly. Production
   --  decryption is reachable only through the per-invocation SPARK gate.
   function Raw_Decrypt (M : System.Address; N : access Length; Secret, C : System.Address; C_Len : Length;
                         AD : System.Address; AD_Len : Length; IV, K : System.Address) return Status
     with Import, Convention => C, External_Name => "crypto_aead_xchacha20poly1305_ietf_decrypt";

   procedure Decode (S : String; B : out Bytes) is
      P : Natural := S'First;
   begin
      if S'Length /= 2 * B'Length then
         raise Program_Error with "wrong fixture size";
      end if;
      for I in B'Range loop
         B (I) := Byte'Value ("16#" & S (P .. P + 1) & "#");
         P := P + 2;
      end loop;
   end Decode;

   procedure Check (OK : Boolean; Name : String) is
   begin
      if not OK then
         raise Program_Error with Name;
      end if;
   end Check;

   procedure Published_XChaCha is
      K : Key;
      IV : Nonce;
      AD : Bytes (1 .. 12);
      M : Bytes (1 .. 114);
      Expected : Bytes (1 .. 130);
      Combined : Bytes (Expected'Range);
      Scratch : Bytes (M'Range) := (others => 16#A5#);
      RC : Status;
      N  : aliased Length;
   begin
      Decode ("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", K);
      Decode ("404142434445464748494a4b4c4d4e4f5051525354555657", IV);
      Decode ("50515253c0c1c2c3c4c5c6c7", AD);
      Decode ("4c616469657320616e642047656e746c656d656e206f662074686520636c6173" &
         "73206f66202739393a204966204920636f756c64206f6666657220796f75206f" &
         "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73" &
         "637265656e20776f756c642062652069742e", M);
      Decode ("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" &
         "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" &
         "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" &
         "21f9664c97637da9768812f615c68b13b52e" & "c0875924c1c7987947deafd8780acf49", Expected);
      Encrypt (K, IV, AD, M, Combined, N, RC);
      Check (RC = 0 and N = Combined'Length and Combined = Expected, "XChaCha encryption");
      RC := Raw_Decrypt (Scratch'Address, N'Access, System.Null_Address, Combined'Address, Combined'Length,
                         AD'Address, AD'Length, IV'Address, K'Address);
      Check (RC = 0 and N = M'Length and Scratch = M, "XChaCha decryption");
      Combined (Combined'Last) := Combined (Combined'Last) xor 1;
      RC := Raw_Decrypt (Scratch'Address, N'Access, System.Null_Address, Combined'Address, Combined'Length,
                         AD'Address, AD'Length, IV'Address, K'Address);
      Check (RC = -1, "XChaCha rejection code");
      Put_Line ("PASS XChaCha draft A.3.1, encrypt/decrypt/reject");
   end Published_XChaCha;

   procedure RFC_4231 is
      --  Standard HMAC zero-padding makes this the 20-byte test case 1 key.
      K : constant Key := (1 .. 20 => 16#0B#, others => 0);
      M : Bytes (1 .. 8);
      Expected : MAC_Tag;
      Tag : MAC_Tag;
      RC : Status;
   begin
      Decode ("4869205468657265", M);
      Decode ("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde", Expected);
      RC := HMAC (Tag'Address, M'Address, M'Length, K'Address);
      Check (RC = 0 and Tag = Expected, "HMAC-SHA-512 truncated to 32 bytes");
      RC := Verify_HMAC (Tag'Address, M'Address, M'Length, K'Address);
      Check (RC = 0, "HMAC success code");
      Tag (Tag'Last) := Tag (Tag'Last) xor 1;
      RC := Verify_HMAC (Tag'Address, M'Address, M'Length, K'Address);
      Check (RC = -1, "HMAC rejection code");
      Put_Line ("PASS RFC 4231 case 1, truncated HMAC/sign/verify/reject");
   end RFC_4231;

   procedure RFC_4231_Long (M, Expected_Hex : String) is
      function Test_HMAC (Tag, Message : System.Address; Size : Interfaces.C.size_t) return Status
        with Import, Convention => C, External_Name => "rspa_test_hmac";
      Expected, Tag : MAC_Tag;
   begin
      Decode (Expected_Hex, Expected);
      Check (Test_HMAC (Tag'Address, M'Address, M'Length) = 0 and then Tag = Expected,
             "RFC 4231 multi-block key/message");
   end RFC_4231_Long;

   procedure Inconsistent_Record is
      Enc : Key;
      MAC : Key;
      IV : Nonce;
      H : Bytes (1 .. 40);
      Cipher : Bytes (1 .. 5);
      Bad_Tag : Bytes (1 .. 16);
      Outer : MAC_Tag;
      Scratch : Bytes (Cipher'Range) := (others => 16#A5#);
      Signed : MAC_Tag;
      N  : aliased Length;
      RC : Status;
   begin
      Decode ("a6fa31ad16368f6f5a999e60d1f79aaa323ee6f30d947b8e84746b3089cdc864", Enc);
      Decode ("5b17147a86ea023800e2708328a8a74853ebd3d8489550462dbe58217cbd3f33", MAC);
      Decode ("000102030405060708090a0b0c0d0e0f1011121314151617", IV);
      Decode ("e8d9eb2727", Cipher);
      Decode ("f4a6808d51ab5c53828e28540904de06", Bad_Tag);
      Decode ("d27bbc88ead9a15fdc67f3ec668b52abbe42564a7e171f7d6bc250ff0007184d", Outer);
      Decode ("000000010300000018", H (1 .. 9));
      H (10 .. 33) := IV;
      Decode ("00000003637478", H (34 .. 40));
      Sign_Frame (MAC, IV, H (38 .. 40), Cipher & Bad_Tag, Signed, RC);
      Check (RC = 0 and then Signed = Outer, "streaming HMAC fixture");
      Verify_Frame (MAC, IV, H (38 .. 40), Cipher & Bad_Tag, Outer, RC);
      Check (RC = 0, "inconsistent fixture must pass outer verifier");
      Signed (1) := Signed (1) xor 1;
      Verify_Frame (MAC, IV, H (38 .. 40), Cipher & Bad_Tag, Signed, RC);
      Check (RC = -1, "streaming HMAC rejection code");
      Verify_And_Decrypt (Enc, MAC, IV, H (38 .. 40), Cipher & Bad_Tag, Outer, Scratch, N, RC);
      Check (RC = -1, "inconsistent fixture must fail inner verifier");
      Put_Line ("PASS inconsistent record has valid outer HMAC and invalid inner tag");
   end Inconsistent_Record;
begin
   Check (Init in 0 .. 1, "sodium_init");
   Published_XChaCha;
   RFC_4231;
   RFC_4231_Long ("Test Using Larger Than Block-Size Key - Hash Key First",
                  "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352");
   RFC_4231_Long ("This is a test using a larger than block-size key and a larger than block-size data. " &
                  "The key needs to be hashed before being used by the HMAC algorithm.",
                  "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944");
   Put_Line ("PASS RFC 4231 cases 6 and 7");
   Inconsistent_Record;
end Provider_Vectors;
