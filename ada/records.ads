with RSPA_Format; use RSPA_Format;
with Open_Model;
with Sodium_Provider;

package Records with SPARK_Mode is
   use type Byte;

   function Can_Open (AAD, Wire : Bytes; Scratch_Cap, Output_Cap : Natural)
     return Boolean is
     (AAD'Length <= Max_AAD and then Wire'Length in Record_Size
      and then Wire (1) = Version
      and then Wire'Length - Overhead <= Scratch_Cap
      and then Wire'Length - Overhead <= Output_Cap)
     with Pre => Wire'First = 1;

   procedure Check_Outer (MAC : Key; AAD, Wire : Bytes; Valid : out Boolean)
     with Global => null, Pre => Wire'First = 1 and then Wire'Length in Record_Size
       and then AAD'Length <= Max_AAD and then Wire (1) = Version,
       Post => Valid = Open_Model.Outer_Valid (MAC, AAD, Wire);

   --  Private, fresh storage can become an owned result only after success.
   procedure Open_Private (Enc, MAC : Key; AAD, Wire : Bytes; Work : in out Bytes;
                           Written : out Natural; OK : out Boolean)
     with Global => null, Pre => Wire'First = 1 and then Work'First = 1,
       Post => OK = (Can_Open (AAD, Wire, Work'Length, Work'Length)
                      and then Open_Model.Tags_Valid (Enc, MAC, AAD, Wire))
         and then (if OK then Written = Wire'Length - Overhead and then Written <= Work'Length
                   and then (for all I in 1 .. Written =>
                      Work (I) = Open_Model.Plain_Byte (Enc, AAD, Wire, I))
                   and then (for all I in Work'Range =>
                      (if I > Written then Work (I) = Work'Old (I)))
                   else Written = 0 and then (for all I in Work'Range => Work (I) = 0));

   procedure Open_Record (Enc, MAC : Key; AAD, Wire : Bytes;
                          Scratch, Output : in out Bytes;
                          Written : out Natural; OK : out Boolean)
     with Global => null,
       Pre => Wire'First = 1 and then Output'First = 1 and then Scratch'First = 1,
       Post =>
         OK = (Can_Open (AAD, Wire, Scratch'Length, Output'Length)
               and then Open_Model.Tags_Valid (Enc, MAC, AAD, Wire))
         and then (if OK then
                     Written = Wire'Length - Overhead and then
                     (for all I in Output'Range =>
                        (if I <= Written then
                           Output (I) = Open_Model.Plain_Byte (Enc, AAD, Wire, I)
                         else Output (I) = Output'Old (I)))
                   else Written = 0 and then Output = Output'Old)
         and then (for all I in Scratch'Range => Scratch (I) = 0);

   procedure Seal_Record (Enc, MAC : Key; IV : Nonce; AAD, Message : Bytes;
                          Wire : in out Bytes; Written : out Natural; OK : out Boolean)
     with Global => null, Pre => Wire'First = 1,
       Post => (if Sodium_Provider.Sealing_Operational and then AAD'Length <= Max_AAD
                    and then Message'Length <= Max_Text and then Wire'Length >= Overhead + Message'Length
                then OK)
         and then (if OK then AAD'Length <= Max_AAD and then Message'Length <= Max_Text
                  and then Written = Overhead + Message'Length and then Written <= Wire'Length
                  and then (for all I in Wire'Range => (if I > Written then Wire (I) = Wire'Old (I)))
                  and then Wire (1) = Version and then Wire (Nonce_First .. Cipher_First - 1) = IV
                  and then Open_Model.Tags_Valid (Enc, MAC, AAD, Wire (1 .. Written))
                  and then (for all I in 1 .. Message'Length =>
                    Open_Model.Plain_Byte (Enc, AAD, Wire (1 .. Written), I) =
                      Message (Message'First + (I - 1)))
                else Written = 0 and then (for all I in Wire'Range => Wire (I) = 0));
end Records;
