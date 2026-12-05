with Interfaces.C;
with Ada.Real_Time; use Ada.Real_Time;
with Ada.Text_IO; use Ada.Text_IO;
with RSPA_Format; use RSPA_Format;
with Sodium_Provider; use Sodium_Provider;

procedure Probe is
   use type Status, Length, Byte;
   function Init return Status with Import, Convention => C, External_Name => "sodium_init";
   procedure Set_Fault (Mode : Status) with Import, Convention => C, External_Name => "set_fault";
   function Input_Size return Interfaces.C.int with Import, Convention => C, External_Name => "input_size";
   function Repetitions return Interfaces.C.int with Import, Convention => C, External_Name => "repetitions";
   package Times is new Ada.Text_IO.Fixed_IO (Duration);
   Size : constant Natural := Natural (Input_Size);
   Repeats : constant Positive := Positive (Repetitions);
   K : constant Key := (others => 1);
   IV : constant Nonce := (others => 2);
   H : constant Bytes (1 .. 37) := (others => 3);
   M : constant Bytes (1 .. Size) := (others => 4);
   C : Bytes (11 .. 10 + Size + Inner_Size);
   N : Length;
   RC : Status;
   Start : Time;
begin
   if Init < 0 then
      raise Program_Error;
   end if;
   --  The shim initializes only byte one on anomalous returns. The Ada
   --  formal has a nondefault lower bound, and every byte copied out is read.
   for I in Status range 1 .. 3 loop
      C := (others => 16#A5#);
      Set_Fault (I);
      Encrypt (K, IV, H, M, C, N, RC);
      if (I = 1 and then RC /= -1) or else (I /= 1 and then RC /= 0)
        or else (I = 2 and then N /= 1) or else (I = 3 and then N <= Length (C'Length))
        or else (C (C'First) /= 0 and then C (C'First) /= 16#CC#)
        or else (for some J in C'First + 1 .. C'Last => C (J) /= 0)
      then
         raise Program_Error with "partial provider output copied out";
      end if;
   end loop;
   Set_Fault (0);
   Start := Clock;
   for I in 1 .. Repeats loop
      Encrypt (K, IV, H, M, C, N, RC);
      if RC /= 0 or else N /= Length (C'Length) then
         raise Program_Error with "unexpected provider result";
      end if;
   end loop;
   Times.Put (To_Duration (Clock - Start), Fore => 1, Aft => 9, Exp => 0);
   New_Line;
end Probe;
