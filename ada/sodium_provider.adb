with System;

package body Sodium_Provider with SPARK_Mode => Off is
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
   function Frame_MAC (Tag, K, H_Prefix, H : Ptr; H_Len : Interfaces.C.size_t;
                       C_Prefix, Combined : Ptr; C_Len : Interfaces.C.size_t;
                       T_Prefix : Ptr) return Status
     with Import, Convention => C, External_Name => "rspa_frame_mac";
   function Compare_32 (A, B : Ptr) return Status
     with Import, Convention => C, External_Name => "crypto_verify_32";

   procedure Sign_Frame (K : Key; H, Combined : Bytes; Tag : out MAC_Tag; RC : out Status) is
      C_Len : constant Natural := Combined'Length - Inner_Size;
      HP : constant Prefix := BE32 (H'Length);
      CP : constant Prefix := BE32 (C_Len);
      TP : constant Prefix := BE32 (Inner_Size);
      Dummy : aliased Byte := 0;
      HP_Data : constant Ptr := (if H'Length = 0 then Dummy'Address else H'Address);
   begin
      Tag := (others => 0);
      RC := Frame_MAC (Tag'Address, K'Address, HP'Address, HP_Data,
                       Interfaces.C.size_t (H'Length), CP'Address, Combined'Address,
                       Interfaces.C.size_t (C_Len), TP'Address);
   end Sign_Frame;

   procedure Verify_Frame (K : Key; H, Combined : Bytes; Tag : MAC_Tag; RC : out Status) is
      Expected : MAC_Tag;
   begin
      Sign_Frame (K, H, Combined, Expected, RC);
      if RC = 0 then
         RC := Compare_32 (Expected'Address, Tag'Address);
      end if;
      Erase (Expected);
   end Verify_Frame;

   procedure Encrypt (K : Key; IV : Nonce; H, Message : Bytes;
                      Combined : out Bytes; N : out Length; RC : out Status) is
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

   procedure Decrypt (K : Key; IV : Nonce; H, Combined : Bytes;
                      Scratch : in out Bytes; N : out Length; RC : out Status) is
      Written : aliased Length := 0;
      Dummy : aliased Byte := 0;
   begin
      RC := C_Decrypt ((if Scratch'Length = 0 then System.Null_Address else Scratch'Address),
                       Written'Access, System.Null_Address,
                       Combined'Address, Length (Combined'Length),
                       (if H'Length = 0 then Dummy'Address else H'Address),
                       Length (H'Length), IV'Address, K'Address);
      Clear_Provider_Stack (Stack_Clear_Size);
      N := Written;
   end Decrypt;

   procedure Erase (Scratch : in out Bytes) is
   begin
      if Scratch'Length > 0 then
         C_Erase (Scratch'Address, Interfaces.C.size_t (Scratch'Length));
      end if;
   end Erase;
end Sodium_Provider;
