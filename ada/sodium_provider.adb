with System;

package body Sodium_Provider with SPARK_Mode is
   use type Interfaces.C.size_t;
   subtype Ptr is System.Address;

   function C_Encrypt (C : Ptr; N : access Length; M : Ptr; M_Len : Length;
                       AD : Ptr; AD_Len : Length; Secret, IV, K : Ptr)
     return Status with Import, Convention => C,
     External_Name => "crypto_aead_xchacha20poly1305_ietf_encrypt";
   function C_Decrypt (M : Ptr; N : access Length; Secret, C : Ptr; C_Len : Length;
                       AD : Ptr; AD_Len : Length; IV, K : Ptr)
     return Status with Import, Convention => C,
     External_Name => "crypto_aead_xchacha20poly1305_ietf_decrypt";
   procedure C_Erase (P : Ptr; Size : Interfaces.C.size_t)
     with Import, Convention => C, External_Name => "sodium_memzero";
   procedure Clear_Provider_Stack (Size : Interfaces.C.size_t)
     with Import, Convention => C, External_Name => "sodium_stackzero";
   --  Best-effort clearing of the returned AEAD call frames on the pinned
   --  implementation. Registers and active caller frames are outside its scope.
   Stack_Clear_Size : constant := 4_096;
   --  The matching C static assertions are compiled against the pinned headers.
   type HMAC_State is array (1 .. 416) of Byte with Alignment => 8, Component_Size => 8;
   function HMAC_Init (State, K : Ptr; Size : Interfaces.C.size_t) return Status
     with Import, Convention => C, External_Name => "crypto_auth_hmacsha512256_init";
   function HMAC_Update (State, Data : Ptr; Size : Length) return Status
     with Import, Convention => C, External_Name => "crypto_auth_hmacsha512256_update";
   function HMAC_Final (State, Tag : Ptr) return Status
     with Import, Convention => C, External_Name => "crypto_auth_hmacsha512256_final";
   function Compare_32 (A, B : Ptr) return Status
     with Import, Convention => C, External_Name => "crypto_verify_32";

   procedure Sign_Frame (K : Key; IV : Nonce; AAD, Combined : Bytes; Tag : out MAC_Tag; RC : out Status)
     with SPARK_Mode => Off is
      State : HMAC_State;
      C_Len : constant Natural := Combined'Length - Inner_Size;
      HP : constant Prefix := BE32 (Header_Base + AAD'Length);
      Version_Field : constant Bytes := BE32 (1) & Version & BE32 (Nonce'Length);
      AP : constant Prefix := BE32 (AAD'Length);
      CP : constant Prefix := BE32 (C_Len);
      TP : constant Prefix := BE32 (Inner_Size);
      procedure Feed (Data : Bytes) is
      begin
         if RC = 0 and then Data'Length /= 0 then
            RC := HMAC_Update (State'Address, Data'Address, Length (Data'Length));
         end if;
      end Feed;
   begin
      Tag := (others => 0);
      RC := HMAC_Init (State'Address, K'Address, Key'Length);
      Feed (HP);
      Feed (Version_Field);
      Feed (IV);
      Feed (AP);
      Feed (AAD);
      Feed (CP);
      Feed (Combined (Combined'First .. Combined'Last - Inner_Size));
      Feed (TP);
      Feed (Combined (Combined'Last - Inner_Size + 1 .. Combined'Last));
      if RC = 0 then
         RC := HMAC_Final (State'Address, Tag'Address);
      end if;
      C_Erase (State'Address, State'Size / 8);
      Clear_Provider_Stack (Stack_Clear_Size);
   end Sign_Frame;

   procedure Verify_Frame (K : Key; IV : Nonce; AAD, Combined : Bytes; Tag : MAC_Tag; RC : out Status)
     with SPARK_Mode => Off is
      Expected : MAC_Tag;
   begin
      Sign_Frame (K, IV, AAD, Combined, Expected, RC);
      if RC = 0 then
         RC := Compare_32 (Expected'Address, Tag'Address);
      end if;
      Erase (Expected);
   end Verify_Frame;

   procedure Encrypt (K : Key; IV : Nonce; H, Message : Bytes;
                      Combined : out Bytes; N : out Length; RC : out Status) with SPARK_Mode => Off is
      Written : aliased Length := 0;
      Dummy : aliased Byte := 0;
      M : constant Ptr := (if Message'Length = 0 then Dummy'Address else Message'Address);
   begin
      Combined := (others => 0);
      RC := C_Encrypt (Combined'Address, Written'Access, M,
                       Length (Message'Length), (if H'Length = 0 then Dummy'Address else H'Address),
                       Length (H'Length),
                       System.Null_Address, IV'Address, K'Address);
      Clear_Provider_Stack (Stack_Clear_Size);
      N := Written;
   end Encrypt;

   procedure Verify_And_Decrypt (Enc, MAC : Key; IV : Nonce; AAD, Combined : Bytes; Tag : MAC_Tag;
                                 Scratch : in out Bytes; N : out Length; RC : out Status) is
      Checked : Boolean := False with Ghost;

      --  No parameters can substitute a different record between the two calls.
      procedure Check_This_Frame with
        Pre => not Checked and then AAD'Length <= Max_AAD
          and then Combined'Length in Inner_Size .. Max_Text + Inner_Size,
        Post => Checked = (RC = 0) and then
          Checked = Frame_Valid (MAC, Record_Header (IV, AAD), Combined, Tag)
      is
      begin
         Verify_Frame (MAC, IV, AAD, Combined, Tag, RC);
         Checked := RC = 0;
      end Check_This_Frame;

      procedure Decrypt_This_Frame with
        Global => (Proof_In => Checked, Input => (Enc, IV, AAD, Combined), In_Out => Scratch, Output => (N, RC)),
        Pre => Checked and then AAD'Length <= Max_AAD,
        Post => (RC = 0 and then N = Length (Scratch'Length)) =
          AEAD_Valid (Enc, IV, Record_Header (IV, AAD), Combined)
          and then (if RC = 0 and then N = Length (Scratch'Length) then
                     (for all I in Scratch'Range =>
                        Scratch (I) = Clear_Byte (Enc, IV, Record_Header (IV, AAD), Combined, I)));

      procedure Decrypt_This_Frame with SPARK_Mode => Off is
         H : constant Header_Buffer := Header (IV, AAD);
         Written : aliased Length := 0;
      begin
         RC := C_Decrypt ((if Scratch'Length = 0 then System.Null_Address else Scratch'Address),
                          Written'Access, System.Null_Address, Combined'Address, Length (Combined'Length),
                          H'Address, Length (Header_Base + AAD'Length), IV'Address, Enc'Address);
         Clear_Provider_Stack (Stack_Clear_Size);
         N := Written;
      end Decrypt_This_Frame;
   begin
      N := 0;
      Check_This_Frame;
      if RC = 0 then
         pragma Assert (Checked);
         Decrypt_This_Frame;
      end if;
   end Verify_And_Decrypt;

   procedure Erase (Scratch : in out Bytes) with SPARK_Mode => Off is
   begin
      if Scratch'Length > 0 then
         C_Erase (Scratch'Address, Interfaces.C.size_t (Scratch'Length));
      end if;
   end Erase;
end Sodium_Provider;
