with RSPA_Format; use RSPA_Format;
package Stream_Frames with SPARK_Mode, Pure is
   use type Byte;
   Limit : constant := 2 ** 20;
   subtype Position is Natural range 0 .. Limit;
   subtype Chain is Bytes (1 .. 40);
   First_Chain : constant Chain := (others => 0);
   procedure Advance (Index : in out Position; Chain_Bytes : out Chain; Wire : Bytes)
     with Pre => Index < Limit and then Wire'First = 1 and then Wire'Length in Record_Size,
       Post => Index = Index'Old + 1 and then Chain_Bytes (1 .. 4) = BE32 (0)
         and then Chain_Bytes (5 .. 8) = BE32 (Index)
         and then Chain_Bytes (9 .. 40) = Wire (Wire'Last - MAC_Tag'Length + 1 .. Wire'Last);

   --  The largest possible used length (65,531) fits in the two low bytes.
   function Used (Payload : Bytes) return Natural is
     (Natural (Payload (4)) * 256 + Natural (Payload (5)))
     with Pre => Payload'First = 1 and then Payload'Length >= 5;
   function Padding_Valid (Payload : Bytes; Start : Natural) return Boolean
     with Pre => Payload'First = 1 and then Payload'Length in 5 .. Max_Text and then Start in 6 .. Payload'Last + 1,
       Post => Padding_Valid'Result = (for all J in Start .. Payload'Last => Payload (J) = 0);
   function Shape_Valid (Payload : Bytes) return Boolean is
     (Payload'Length in 5 .. Max_Text and then Payload (1) <= 1
      and then Payload (2) = 0 and then Payload (3) = 0
      and then Used (Payload) <= Payload'Length - 5)
     with Pre => Payload'First = 1;
   function Canonical (Payload : Bytes) return Boolean is
     (Shape_Valid (Payload) and then
        (for all J in 6 + Used (Payload) .. Payload'Last => Payload (J) = 0))
     with Pre => Payload'First = 1;
   procedure Encode (Data : Bytes; Final : Boolean; Payload : out Bytes)
     with Pre => Payload'First = 1 and then Payload'Length in 5 .. Max_Text
       and then Data'Length <= Payload'Length - 5,
       Post => Canonical (Payload) and then Used (Payload) = Data'Length
         and then Payload (1) = Boolean'Pos (Final) and then Payload (2 .. 5) = BE32 (Data'Length)
         and then Payload (6 .. 5 + Data'Length) = Data;

   type State is (Reading, Complete, Rejected);
   function Can_Read (S : State; Index : Position) return Boolean is
     (S = Reading and then Index < Limit);
   function On_Failure (S : State; Retryable : Boolean) return State is
     (if Retryable then S else Rejected);
   function Finish (S : State) return Boolean is (S = Complete);
   type Decision is record
      After : State;
      Count : Natural range 0 .. Max_Text - 5;
   end record;
   function Inspect (Before : State; Index : Position; Payload : Bytes) return Decision
     with Pre => Payload'First = 1,
       Post => (if Can_Read (Before, Index) and then Canonical (Payload)
                then Inspect'Result.After = (if Payload (1) = 1 then Complete else Reading)
                  and then Inspect'Result.Count = Used (Payload)
                else Inspect'Result.After = Rejected and then Inspect'Result.Count = 0);
end Stream_Frames;
