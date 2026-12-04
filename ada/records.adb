with Sodium_Provider; use Sodium_Provider;
with Byte_Strings;

package body Records with SPARK_Mode is
   use type Status, Length;

   procedure Check_Outer (MAC : Key; AAD, Wire : Bytes; Valid : out Boolean) is
      L : constant Layout := Fields (Wire'Length);
      H : constant Header_Buffer := Header (Wire (Nonce_First .. Cipher_First - 1), AAD);
      RC : Status;
   begin
      Verify_Frame (MAC, H (1 .. Header_Base + AAD'Length), Wire (Cipher_First .. L.Outer_First - 1),
                    Wire (L.Outer_First .. Wire'Last), RC);
      Valid := RC = 0;
   end Check_Outer;

   procedure Open_Private (Enc, MAC : Key; AAD, Wire : Bytes; Work : in out Bytes;
                           Written : out Natural; OK : out Boolean) is
   begin
      Written := 0;
      OK := False;
      if Can_Open (AAD, Wire, Work'Length, Work'Length) then
         declare
            L : constant Layout := Fields (Wire'Length);
            IV : constant Nonce := Wire (Nonce_First .. Cipher_First - 1);
            Combined : Bytes renames Wire (Cipher_First .. L.Outer_First - 1);
            H : constant Header_Buffer := Header (IV, AAD);
            Used_H : Bytes renames H (1 .. Header_Base + AAD'Length);
            RC : Status;
            N  : Length;
         begin
            Verify_Frame (MAC, Used_H, Combined, Wire (L.Outer_First .. Wire'Last), RC);
            if RC = 0 then
               Decrypt (Enc, IV, Used_H, Combined, Work (1 .. L.Count), N, RC);
               if RC = 0 and then N = Length (L.Count) then
                  Written := L.Count;
                  OK := True;
                  return;
               end if;
            end if;
         end;
      end if;
      Erase (Work);
   end Open_Private;

   procedure Open_Record (Enc, MAC : Key; AAD, Wire : Bytes;
                          Scratch, Output : in out Bytes;
                          Written : out Natural; OK : out Boolean) is
   begin
      Written := 0;
      OK := False;
      if Can_Open (AAD, Wire, Scratch'Length, Output'Length) then
         Open_Private (Enc, MAC, AAD, Wire, Scratch, Written, OK);
         if OK and then Written > 0 then
            Output (1 .. Written) := Scratch (1 .. Written);
         end if;
      end if;
      Erase (Scratch);
   end Open_Record;

   --  Transfer the provider's facts about the sealed fields to the finished
   --  wire view. Equal_Values proves that rebasing a slice preserves every
   --  input to the ghost provider predicates. No runtime copy is required.
   procedure Sealed_View (Enc, MAC : Key; IV : Nonce; AAD, H, Combined : Bytes;
                          Tag : MAC_Tag; Wire, Message : Bytes) with Ghost,
     Pre => Wire'First = 1 and then Wire'Length in Record_Size and then AAD'Length <= Max_AAD
       and then Message'Length <= Max_Text and then Wire'Length = Overhead + Message'Length
       and then IV = Wire (Nonce_First .. Cipher_First - 1)
       and then H'First = 1 and then H = Header (IV, AAD) (1 .. Header_Base + AAD'Length)
       and then Combined = Wire (Cipher_First .. Wire'Last - MAC_Tag'Length)
       and then Tag = Wire (Wire'Last - MAC_Tag'Length + 1 .. Wire'Last)
       and then Frame_Valid (MAC, H, Combined, Tag)
       and then AEAD_Valid (Enc, IV, H, Combined)
       and then (for all I in 1 .. Message'Length =>
         Clear_Byte (Enc, IV, H, Combined, I) = Message (Message'First + (I - 1))),
     Post => Open_Model.Tags_Valid (Enc, MAC, AAD, Wire)
       and then (for all I in 1 .. Message'Length =>
         Open_Model.Plain_Byte (Enc, AAD, Wire, I) = Message (Message'First + (I - 1)));

   procedure Sealed_View (Enc, MAC : Key; IV : Nonce; AAD, H, Combined : Bytes;
                          Tag : MAC_Tag; Wire, Message : Bytes) is
      Outer_Pos : constant Positive := Wire'Last - MAC_Tag'Length + 1;
      Wire_IV : constant Nonce := Wire (Nonce_First .. Cipher_First - 1);
      Wire_Tag : constant MAC_Tag := Wire (Outer_Pos .. Wire'Last);
      Source_H : constant Header_Buffer := Header (IV, AAD);
      Wire_H : constant Header_Buffer := Header (Wire_IV, AAD);
      Used : Bytes renames Wire_H (1 .. Header_Base + AAD'Length);
      C : Bytes renames Wire (Cipher_First .. Outer_Pos - 1);
   begin
      Byte_Strings.Equal_Values (IV, Wire_IV);
      Byte_Strings.Equal_Values (Tag, Wire_Tag);
      pragma Assert (H = Source_H (1 .. Header_Base + AAD'Length));
      pragma Assert (H (1 .. 9) = Used (1 .. 9));
      pragma Assert (H (10 .. 33) = Used (10 .. 33));
      pragma Assert (H (34 .. 37) = BE32 (AAD'Length) and then Used (34 .. 37) = BE32 (AAD'Length));
      pragma Assert (H (38 .. H'Last) = AAD and then Used (38 .. Used'Last) = AAD);
      pragma Assert (H = Used);
      Byte_Strings.Equal_Values (H, Used);
      Byte_Strings.Equal_Values (Combined, C);
      Byte_Strings.Equal_Frames (H, Combined, Used, C);
      Byte_Strings.Equal_Values (Combined (Combined'First .. Combined'Last - Inner_Size),
                                 C (C'First .. C'Last - Inner_Size));
      Byte_Strings.Equal_Values (Combined (Combined'Last - Inner_Size + 1 .. Combined'Last),
                                 C (C'Last - Inner_Size + 1 .. C'Last));
      for I in 1 .. Message'Length loop
         pragma Assert (Open_Model.Plain_Byte (Enc, AAD, Wire, I) =
                        Clear_Byte (Enc, IV, H, Combined, I));
         pragma Loop_Invariant (for all J in 1 .. I =>
           Open_Model.Plain_Byte (Enc, AAD, Wire, J) = Message (Message'First + (J - 1)));
      end loop;
   end Sealed_View;

   procedure Seal_Record (Enc, MAC : Key; IV : Nonce; AAD, Message : Bytes;
                          Wire : in out Bytes; Written : out Natural; OK : out Boolean) is
   begin
      Written := 0;
      OK := False;
      if AAD'Length > Max_AAD or else Message'Length > Max_Text
        or else Wire'Length < Overhead + Message'Length
      then
         Erase (Wire);
         return;
      end if;
      declare
         Size : constant Record_Size := Overhead + Message'Length;
         L : constant Layout := Fields (Size);
         H : constant Header_Buffer := Header (IV, AAD);
         Used_H : Bytes renames H (1 .. Header_Base + AAD'Length);
         Combined : Bytes renames Wire (Cipher_First .. L.Outer_First - 1);
         Expected : constant Bytes := Encryption (Enc, IV, Used_H, Message) with Ghost;
         Tag : MAC_Tag;
         RC : Status;
         N : Length;
      begin
         Wire (1) := Version;
         Wire (Nonce_First .. Cipher_First - 1) := IV;
         Encrypt (Enc, IV, Used_H, Message, Combined, N, RC);
         if RC /= 0 or else N /= Length (Combined'Length) then
            Erase (Wire);
            return;
         end if;
         Sign_Frame (MAC, Used_H, Combined, Tag, RC);
         if RC = 0 then
            Byte_Strings.Equal_Values (Combined (Combined'First .. Combined'Last - Inner_Size),
                                       Expected (Expected'First .. Expected'Last - Inner_Size));
            Byte_Strings.Equal_Values (Combined (Combined'Last - Inner_Size + 1 .. Combined'Last),
                                       Expected (Expected'Last - Inner_Size + 1 .. Expected'Last));
            Byte_Strings.Equal_Frames (Used_H, Combined, Used_H, Expected);
            pragma Assert (Frame_Valid (MAC, Used_H, Expected, Tag));
            Wire (L.Outer_First .. Size) := Tag;
            Sealed_View (Enc, MAC, IV, AAD, Used_H, Expected, Tag, Wire (1 .. Size), Message);
            Written := Size;
            OK := True;
         else
            Erase (Wire);
         end if;
      end;
   end Seal_Record;
end Records;
